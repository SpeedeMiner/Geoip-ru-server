import gzip
import hashlib
import ipaddress
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import tarfile

import pytest

import audit_v41_direct_provenance as audit
from build_v41_overlay import encode_geoip


ADVISORY_FEEDS = ('v2fly-geoip.dat', 'loyalsoldier-ru.dat', 'loyalsoldier-by.dat')
RETIRED_FEEDS = ('davoyan-geoip.dat', 'digne-geoip.dat', 'golukon-geoip.dat', 'grimbird-geoip.dat')
V42_PROFILES = ('v42-pruned', 'v42-authoritative-core')


def verify_provenance(profile, rows):
    payload = b'synthetic input'
    payload_hash = audit.digest(payload)
    origin = f'# selected_origin_input_sha256={payload_hash}\n'.encode()
    provenance = ('LOCAL_FILE\tSTATUS\tSHA256\n' + ''.join(
        f'{name}\t{status}\t{checksum}\n' for name, status, checksum in rows)).encode()
    bindings = dict.fromkeys((
        'base_v37_geoip', 'hydra_geoip', 'regional_rir_inventory',
        'corporate_company_asn_origin_prefixes', 'corporate_core_prefixes',
        'shared_infrastructure_prefixes', 'blocked_exact_and_legacy', 'blocked_resolver_only',
        'kyoresuas_standard_ipv4', 'kyoresuas_standard_ipv6', 'kyoresuas_services_json',
        'w1zardz_direct', 'w1zardz_gaming_exclusions', 'escapingworm_operator_whitelist',
        'regional_admission_exclusions', 'reviewed_ipv6_admission_exclusions',
        'reviewed_operator_prefixes', 'reviewed_unreachable', audit.CDN_KEY,
        'verified_service_overlay',
    ), payload_hash)
    bindings['regional_origin_prefixes'] = audit.digest(origin)
    manifest = {
        'source_profile': profile, 'output_sha256': payload_hash,
        'input_sha256': bindings, 'input_provenance_sha256': audit.digest(provenance),
        'service_sources': {'static-override': {'input_sha256': payload_hash}},
    }
    files = {
        'geoip_RU_v41_manifest.json': json.dumps(manifest).encode(),
        'geoip_RU_input_provenance.tsv': provenance,
        'geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt': origin,
    }

    def read_bytes(path):
        if path.name in (*ADVISORY_FEEDS, *RETIRED_FEEDS) and path.name not in {
            name for name, _, _ in rows
        }:
            raise FileNotFoundError(path)
        return files.get(path.name, payload)

    root = Path('/synthetic-inputs')
    base = root / 'base.dat' if profile == 'legacy' else {}
    with patch.object(Path, 'read_bytes', read_bytes), patch.object(
        Path, 'open', lambda path, *args, **kwargs: io.StringIO(read_bytes(path).decode()),
    ):
        return audit.verify_inputs(root, base, root / 'candidate.dat', root / 'policy')


def downloaded_rows(feeds):
    return [(name, 'downloaded', audit.digest(b'synthetic input')) for name in feeds]


@pytest.mark.parametrize(('profile', 'feeds'), [
    ('legacy', ADVISORY_FEEDS + RETIRED_FEEDS),
    ('v42-pruned', ADVISORY_FEEDS),
    ('v42-authoritative-core', ADVISORY_FEEDS),
])
def test_verify_inputs_accepts_each_profile(profile, feeds):
    assert verify_provenance(profile, downloaded_rows(feeds))['source_profile'] == profile


@pytest.mark.parametrize('missing', RETIRED_FEEDS)
def test_verify_inputs_requires_retired_feeds_for_legacy(missing):
    with pytest.raises(ValueError, match=f'missing upstream raw provenance: {missing}'):
        verify_provenance('legacy', downloaded_rows(
            name for name in ADVISORY_FEEDS + RETIRED_FEEDS if name != missing))


@pytest.mark.parametrize('profile', V42_PROFILES)
@pytest.mark.parametrize('missing', ADVISORY_FEEDS)
def test_verify_inputs_requires_each_v42_advisory_feed(profile, missing):
    with pytest.raises(ValueError, match=f'missing upstream raw provenance: {missing}'):
        verify_provenance(profile, downloaded_rows(name for name in ADVISORY_FEEDS if name != missing))


@pytest.mark.parametrize('problem', ('duplicate', 'status', 'checksum'))
def test_verify_inputs_checks_remaining_v42_provenance(problem):
    rows = downloaded_rows(ADVISORY_FEEDS)
    name, status, checksum = rows[0]
    if problem == 'duplicate':
        rows.append(rows[0])
    elif problem == 'status':
        rows[0] = (name, 'diagnostic-unavailable', checksum)
    else:
        rows[0] = (name, status, '0' * 64)
    with pytest.raises(ValueError, match=f'upstream raw evidence differs from provenance: {name}'):
        verify_provenance('v42-authoritative-core', rows)


def nets(*values):
    return set(map(ipaddress.ip_network, values))


@pytest.mark.parametrize('removed_cidrs', (0, {'ipv4': 0, 'ipv6': 0}))
def test_global_guard_accepts_verified_empty_mask(tmp_path, removed_cidrs):
    path = tmp_path / 'v41-global-geoip-exclusions.txt'
    path.touch()
    guard = {'removed_cidrs': removed_cidrs, 'mask_sha256': audit.digest(b'')}
    assert audit.read_global_guard_mask(path, guard) == set()


@pytest.mark.parametrize(('content', 'guard', 'error', 'message'), [
    (None, {'removed_cidrs': 0, 'mask_sha256': audit.digest(b'')},
     FileNotFoundError, 'v41-global-geoip-exclusions'),
    (b'', {'removed_cidrs': 0, 'mask_sha256': '0' * 64},
     ValueError, 'mask differs from manifest'),
    (b'', {'removed_cidrs': {'ipv4': 1, 'ipv6': 0}, 'mask_sha256': audit.digest(b'')},
     ValueError, 'nonzero removals'),
    (b'broken\n', {'removed_cidrs': 0, 'mask_sha256': audit.digest(b'')},
     ValueError, 'no valid CIDRs'),
    (b'192.0.2.0/24\nbroken\n',
     {'removed_cidrs': 1, 'mask_sha256': audit.digest(b'192.0.2.0/24\n')},
     ValueError, 'invalid CIDR'),
])
def test_global_guard_rejects_invalid_mask(tmp_path, content, guard, error, message):
    path = tmp_path / 'v41-global-geoip-exclusions.txt'
    if content is not None:
        path.write_bytes(content)
    with pytest.raises(error, match=message):
        audit.read_global_guard_mask(path, guard)


@pytest.mark.parametrize('content', (
    b'192.0.2.0/24\n192.0.2.0/24\n',
    b'192.0.2.0/24 # extra\n',
    b'192.0.2.0/24',
))
def test_global_guard_rejects_noncanonical_mask_bytes(tmp_path, content):
    path = tmp_path / 'v41-global-geoip-exclusions.txt'
    path.write_bytes(content)
    guard = {'removed_cidrs': {'ipv4': 1, 'ipv6': 0},
             'mask_sha256': audit.digest(b'192.0.2.0/24\n')}
    with pytest.raises(ValueError, match='mask differs from manifest'):
        audit.read_global_guard_mask(path, guard)


def test_global_guard_accepts_canonical_nonempty_mask(tmp_path):
    path = tmp_path / 'v41-global-geoip-exclusions.txt'
    content = b'192.0.2.0/24\n2001:db8::/32\n'
    path.write_bytes(content)
    guard = {'removed_cidrs': {'ipv4': 1, 'ipv6': 1},
             'mask_sha256': audit.digest(content)}
    assert audit.read_global_guard_mask(path, guard) == nets('192.0.2.0/24', '2001:db8::/32')


class DirectProvenanceAuditTests(unittest.TestCase):
    def test_new_provider_overlap_warning_distinguishes_feed_and_dat_changes(self):
        def family(added, feed):
            return {'candidate':'10', 'added':str(added), 'removed':'0',
                    'provider_snapshot_effect_on_previous_dat':feed}
        report = {'provider_snapshot_fetched_at':'new', 'previous_provider_snapshot_fetched_at':'old',
                  'providers': {'p':{'status':'AVAILABLE', 'families':{
                      '4':family(0, {'added':'2','removed':'0'}), '6':family(0, None)}},
                      'missing':{'status':'UNAVAILABLE', 'families':{}}},
                  'hydra': {'4':{'only_counterfactual':'1'}, '6':{'only_counterfactual':'0'}}}
        self.assertTrue(audit.has_new_provider_overlap(report))
        out = io.StringIO()
        audit.write_summary(report, out)
        self.assertIn('Provider-feed effect on previous DAT: +2/−0', out.getvalue())
        self.assertIn('Provider-feed effect on the previous DAT: unknown', out.getvalue())
        report['providers']['p']['families']['4']['provider_snapshot_effect_on_previous_dat']['added'] = '0'
        self.assertFalse(audit.has_new_provider_overlap(report))
        report['providers']['p']['families']['6']['added'] = '1'
        self.assertTrue(audit.has_new_provider_overlap(report))

    def test_summary_reports_unavailable_provider_and_baseline_as_unknown(self):
        report = {
            'provider_snapshot_fetched_at': '2026-11-15T00:00:00Z',
            'previous_provider_snapshot_fetched_at': None,
            'providers': {'incomplete': {'status':'UNAVAILABLE', 'families':{}}},
            'hydra': {'4':{'only_counterfactual':'1'}, '6':{'only_counterfactual':'0'}},
        }
        out = io.StringIO()
        audit.write_summary(report, out)
        self.assertIn('incomplete: unavailable; overlap is unknown', out.getvalue())
        self.assertIn('feed changes are unknown', out.getvalue())
        self.assertNotIn('incomplete: DIRECT overlap IPv4=0', out.getvalue())

    def test_provider_formats_filter_cloudfront_and_preserve_families(self):
        doc = {'prefixes':[{'ip_prefix':'192.0.2.0/24','service':'EC2'},
                           {'ip_prefix':'198.51.100.0/24','service':'CLOUDFRONT'}],
               'ipv6_prefixes':[{'ipv6_prefix':'2001:db8::/48','service':'CLOUDFRONT'}]}
        spec = {'format':'aws-json','families':[4,6], 'service':'CLOUDFRONT'}
        self.assertEqual(audit.provider_networks(spec,[json.dumps(doc)]),
                         nets('198.51.100.0/24','2001:db8::/48'))
        with self.assertRaises(ValueError):
            audit.provider_networks({'format':'cidr-lines','families':[4,6]}, ['<html>error</html>'])
        with self.assertRaises(ValueError):
            audit.provider_networks({'format':'cidr-lines','families':[4,6]}, ['192.0.2.0/24'])

    def test_split_does_not_assign_whole_aggregate_from_first_address(self):
        scope=[(0,255)]
        layers={'one':[(0,127)],'two':[(128,255)],'moas':[(64,191)]}
        self.assertEqual(list(audit.split_evidence(scope,layers)),[
            (0,63,('one',)),(64,127,('moas','one')),
            (128,191,('moas','two')),(192,255,('two',))])

    def run_report(self, previous, candidate, layers, providers, **kwargs):
        with TemporaryDirectory() as tmp:
            a,b = Path(tmp)/'old.dat', Path(tmp)/'new.dat'
            for path, values in [(a,previous),(b,candidate)]:
                path.write_bytes(encode_geoip({'RU':values,'PRIVATE':nets('10.0.0.0/8','fc00::/7')}))
            return audit.build_report(a,b,providers,layers,set(),**kwargs)

    def test_hydra_only_is_counterfactual_not_just_outside_region(self):
        route = nets('192.0.2.0/24','2001:db8::/48')
        layers = {'v37-base':nets('192.0.2.0/25','2001:db8::/48'),
                  'hydra-direct':route, 'corporate':set()}
        provider = {'p':({'scope':'fixture','owner':'test'},route),
                    'unknown':({'scope':'partial not obtained','owner':'unknown'},None)}
        r=self.run_report(route,route,layers,provider)
        self.assertEqual(r['hydra']['4']['only_counterfactual'],'128')
        self.assertEqual(r['hydra']['4']['outside_regional_corporate'],'256')
        self.assertEqual(r['hydra']['6']['only_counterfactual'],'0')
        self.assertEqual(r['hydra']['6']['outside_regional_corporate'],str(2**80))
        self.assertIsNone(r['providers']['unknown']['overlap'])
        self.assertEqual(len([x for x in r['rows'] if x['family']==4 and x['provider']=='p']),2)
        r=self.run_report(route,route,layers,provider,origins={'origin:AS1':route,'origin:AS2':route})
        self.assertTrue(all({'origin:AS1','origin:AS2'} <= set(x['candidate_evidence']) for x in r['rows']))

    def test_hydra_counterfactual_reapplies_geographic_admission_mask(self):
        route = nets('192.0.2.0/24', '2001:db8::/48')
        reviewed = nets('192.0.2.0/25', '2001:db8::/49')
        report = self.run_report(route, route, {'v37-base': route, 'hydra-whitelist': reviewed}, {},
                                 no_hydra_masks=reviewed)
        self.assertEqual(report['hydra']['4']['only_counterfactual'], '128')
        self.assertEqual(report['hydra']['6']['only_counterfactual'], str(2**79))

    def test_equal_dat_does_not_hide_provider_snapshot_effect(self):
        route=nets('192.0.2.0/24','2001:db8::/48')
        spec={'scope':'test','owner':'test'}
        r=self.run_report(route,route,{'v37-base':route},{'p':(spec,route)},
                          previous_providers={'p':(spec,nets('192.0.2.0/25'))})
        f=r['providers']['p']['families']['4']
        self.assertEqual(f['added'],'0')
        self.assertEqual(f['provider_snapshot_effect_on_previous_dat']['added'],'128')
        self.assertEqual([row['cidr'] for row in r['rows'] if row['status']=='provider-snapshot-new' and row['family']==4], ['192.0.2.128/25'])

    def test_exact_moas_retains_unselected_origin_without_attributing_covering_prefix(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)
            origins = {'origin:AS10[RIR-RU]': nets('192.0.2.0/24')}
            with tarfile.open(path/'as-ip-blocks.tar.gz', 'w:gz') as archive:
                for asn, v4 in ((10, '192.0.2.0/24'), (11, '192.0.2.0/24'), (12, '192.0.2.0/23')):
                    payload = json.dumps({'asn':asn,'prefixes':{'ipv4':[v4]}}).encode()
                    info = tarfile.TarInfo(f'as/{asn}/aggregated.json')
                    info.size = len(payload)
                    archive.addfile(info,io.BytesIO(payload))
            with patch.object(audit,'verify_archive') as verify:
                self.assertEqual(audit.add_exact_moas_evidence(path,origins),1)
            verify.assert_called_once()
            self.assertEqual(set(origins),{'origin:AS10[RIR-RU]',
                'observed-exact-moas:AS10','observed-exact-moas:AS11'})

    def test_effective_mask_cannot_be_replaced_by_unrelated_ranges(self):
        telegram = '149.154.160.0/20\n2001:b28:f23d::/48\n'
        layers = {label:set() for label in ('rir-RU','rir-BY','rir-KZ',
            'selected-origins','corporate','w1zardz-service-direct','reviewed-operators')}
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            hashes={'telegram_official':{'input_sha256':hashlib.sha256(telegram.encode()).hexdigest()}}
            (root/'telegram-official-cidrs.txt').write_text(telegram)
            (root/'geoip_RU_v41_blocked_ip_exclusions.txt').write_text('4.4.4.4/32\n')
            (root/'geoip_RU_blocked_ip_exact_and_legacy_hard.txt').write_text(
                '8.8.8.8/32 # sources=reviewed-rkn-ip-record\n')
            (root/'geoip_RU_v41_rir_ru_and_company_origin_prefixes.txt').write_text(
                '8.8.8.8/32 # AS15169\n')
            for name in (
                         'geoip_RU_blocked_ipresolve_resolver_only.txt',
                         'geoip_RU_company_asn_core_bgp_prefixes.txt',
                         'geoip_RU_shared_infrastructure_bgp_prefixes.txt','w1zardz-ru-ipv4.txt'):
                (root/name).write_text('8.8.8.8/32\n')
            (root/'geoip_RU_shared_infrastructure_bgp_prefixes.txt').write_text('9.9.9.9/32\n')
            with patch.object(audit.b,'build_service_protection_masks',return_value=(set(),set())):
                with self.assertRaisesRegex(ValueError,'effective exclusions differ'):
                    audit.verified_effective_mask(root,layers,hashes)
                (root/'geoip_RU_v41_blocked_ip_exclusions.txt').write_text(telegram+'8.8.8.8/32\n')
                self.assertEqual(audit.verified_effective_mask(root,layers,hashes),
                    nets('149.154.160.0/20','2001:b28:f23d::/48','8.8.8.8/32'))

    def test_new_and_removed_segments_are_not_blended(self):
        old=nets('192.0.2.0/25','2001:db8::/48')
        new=nets('192.0.2.128/25','2001:db8::/48')
        provider={'p':({'scope':'test','owner':'test'},nets('192.0.2.0/24','2001:db8::/48'))}
        r=self.run_report(old,new,{'v37-base':new},provider)
        self.assertEqual({x['status'] for x in r['rows'] if x['provider']=='p'},{'new','existing','removed'})
        self.assertEqual(r['providers']['p']['families']['4']['removed'],'128')

    def test_wrong_layers_fail_instead_of_reporting_false_attribution(self):
        route=nets('192.0.2.0/24','2001:db8::/48')
        with self.assertRaisesRegex(ValueError,'reconstruct'):
            self.run_report(route,route,{'v37-base':nets('192.0.2.0/25')},{})

    def test_snapshot_hash_mismatch_is_fatal(self):
        catalog={'schema':1,'sources':[]};raw=json.dumps(catalog)
        doc={'schema':1,'catalog':catalog,'catalog_raw':raw,
             'catalog_sha256':hashlib.sha256(raw.encode()).hexdigest(),'status':{},
             'files':{'https://example.invalid':{'sha256':'0'*64,'bytes':1,'payload':'x'}}}
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/'snapshot.gz';p.write_bytes(gzip.compress(json.dumps(doc).encode()))
            with self.assertRaisesRegex(ValueError,'identity'):
                audit.load_snapshot(p)


if __name__ == '__main__':
    unittest.main()

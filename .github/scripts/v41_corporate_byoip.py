"""Parse specifically reviewed corporate address space, including BYOIP.

The registry is evidence of the claimed address space, not of live BGP or
service reachability. Review dates are advisory and never expire a row.
"""
import csv
from datetime import date
import ipaddress
from pathlib import Path
from urllib.parse import urlsplit

FIELDS = ['prefix', 'company', 'evidence_url', 'checked_on', 'review_after']


def read_registry(path: Path):
    records = {}
    with path.open(encoding='utf-8-sig', newline='') as stream:
        rows = csv.DictReader(stream, delimiter='\t')
        if rows.fieldnames != FIELDS:
            raise ValueError(f'{path}: invalid corporate BYOIP header')
        for row in rows:
            if None in row or any(not row.get(key) or row[key] != row[key].strip() for key in FIELDS):
                raise ValueError(f'{path}:{rows.line_num}: missing, extra, or untrimmed field')
            prefix = ipaddress.ip_network(row['prefix'], strict=True)
            if prefix.prefixlen == 0 or str(prefix) != row['prefix']:
                raise ValueError(f'{path}:{rows.line_num}: noncanonical or default prefix')
            if prefix in records:
                raise ValueError(f'{path}:{rows.line_num}: duplicate prefix')
            u = urlsplit(row['evidence_url'])
            if u.scheme != 'https' or not u.hostname or u.username or u.password or u.fragment:
                raise ValueError(f'{path}:{rows.line_num}: expected HTTPS evidence URL')
            checked = date.fromisoformat(row['checked_on'])
            review = date.fromisoformat(row['review_after'])
            if checked.isoformat() != row['checked_on'] or review.isoformat() != row['review_after'] or review < checked:
                raise ValueError(f'{path}:{rows.line_num}: invalid review date')
            records[prefix] = dict(row)
    return records

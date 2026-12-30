# Explicit client allowlists.
readonly -a V41_LEGACY_CDN_FILES=(geoip_RU.dat geoip_RU.srs geoip_PRIVATE.srs)
# This exact intermediate tree was already present before geoip_RU.txt was added.
readonly -a V41_PRE_PLAINTEXT_CDN_FILES=(geoip_PRIVATE.srs geoip_RU.dat geoip_RU.mrs geoip_RU.mrs.sha256sum geoip_RU.srs)
readonly -a V41_PRE_SPLIT_TXT_CDN_FILES=(geoip_PRIVATE.srs geoip_RU.dat geoip_RU.mrs geoip_RU.mrs.sha256sum geoip_RU.srs geoip_RU.txt geoip_RU.txt.sha256sum)
readonly -a V41_PRE_NO_SIDECAR_CDN_FILES=(geoip_PRIVATE.srs geoip_RU.dat geoip_RU.mrs geoip_RU.mrs.sha256sum geoip_RU.srs geoip_RU.txt geoip_RU.txt.sha256sum geoip_RU_v4.txt geoip_RU_v6.txt)
readonly -a V41_CLIENT_BINARIES=(geoip_RU.dat geoip_RU.srs geoip_PRIVATE.srs geoip_RU.mrs geoip_RU.txt geoip_RU_v4.txt geoip_RU_v6.txt)
readonly -a V41_CLIENT_ASSETS=(geoip_RU.dat geoip_RU.dat.sha256sum geoip_RU.srs geoip_RU.srs.sha256sum geoip_PRIVATE.srs geoip_PRIVATE.srs.sha256sum geoip_RU.mrs geoip_RU.mrs.sha256sum geoip_RU.txt geoip_RU.txt.sha256sum geoip_RU_v4.txt geoip_RU_v4.txt.sha256sum geoip_RU_v6.txt geoip_RU_v6.txt.sha256sum)
readonly -a V41_CDN_FILES=(geoip_RU.dat geoip_RU.srs geoip_PRIVATE.srs geoip_RU.mrs geoip_RU.txt geoip_RU_v4.txt geoip_RU_v6.txt)

#!/usr/bin/env python3
"""A second implementation of docs/FORMATS.md, written from the document and not from the Rust code.

    python scripts/check-format-vectors.py [crates/sentinel-core/testdata/format-vectors.json]

Recomputes canonical JSON, key identifiers, recipient commitments, the beacon token, every
signed message, and verifies every P-256 signature in the vectors file. (ML-DSA is checked by
the Rust test; Python has no FIPS 204 library in this environment.) Needs the `cryptography`
package. Exits non-zero on the first difference.
"""
import hashlib, hmac, json, struct, sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

passed = 0


def ok(cond, what):
    global passed
    if not cond:
        sys.exit(f'FAIL: {what}')
    passed += 1


def canon(v):
    # keys sorted by byte value at every level, no whitespace (section 1)
    return json.dumps(v, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def h256(b):
    return hashlib.sha256(b).hexdigest()


def hmac_parts(key, parts):
    m = hmac.new(key, digestmod=hashlib.sha256)
    for p in parts:
        m.update(struct.pack('>Q', len(p)))
        m.update(p)
    return m.digest()


def p256_verify(pub, msg, sig_hex):
    sec1 = bytes.fromhex(pub['sec1'])
    if h256(sec1) != pub['id'] or sig_hex != sig_hex.lower() or len(sig_hex) != 128:
        return False
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), sec1)
    raw = bytes.fromhex(sig_hex)
    der = encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big'))
    try:
        key.verify(der, msg.encode(), ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def p256_public_from_secret(secret_hex):
    k = ec.derive_private_key(int(secret_hex, 16), ec.SECP256R1())
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    sec1 = k.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    return {'sec1': sec1.hex(), 'id': h256(sec1)}


def norm_number(n):
    d = ''.join(c for c in n if c.isdigit())
    return '1' + d if len(d) == 10 else d


def main(path):
    v = json.load(open(path, encoding='utf-8'))
    k = v['keys']
    ok(canon(v['canonical_json']['input']) == v['canonical_json']['output'], 'canonical JSON')
    for name in ('institution', 'device'):
        ok(p256_public_from_secret(k[name + '_secret']) == k[name], f'{name} key id is SHA-256 of the compressed point')
    ok(p256_public_from_secret(k['root_ec_secret']) == k['root']['ec'], 'root P-256 key')
    ok(h256(bytes.fromhex(k['root']['pq']['key'])) == k['root']['pq']['id'], 'root ML-DSA key id')

    r = v['registry']
    body = canon(r['body'])
    ok(body == r['canonical_body'], 'registry canonical body')
    ok(r['ec_message'] == 'sentinel-registry/v1|' + body, 'registry P-256 message')
    ok(r['pq_message'] == f'sentinel-pq-registry/v1|{k["root"]["ec"]["id"]}|' + body, 'registry ML-DSA message')
    ok(p256_verify(k['root']['ec'], r['ec_message'], r['sig']['ec']), 'registry P-256 half verifies')
    ok(r['sig']['pq']['key'] == k['root']['pq'], 'registry ML-DSA half made by the pinned key')
    ok(r['body']['revoked'] == sorted(set(r['body']['revoked'])), 'revoked list sorted and unique')

    K = bytes.fromhex(v['recipient']['pairwise_secret'])
    inst = r['body']['institutions'][0]['id']
    ok(hmac_parts(K, [b'sentinel-recipient/v1', b'enrolled', inst.encode()]).hex() == v['recipient']['enrolled_commitment'],
       'enrolled recipient commitment')
    addr = v['recipient']['address_input'].strip().lower()
    ok(hmac_parts(b'sentinel-recipient/v1', [b'address', inst.encode(), addr.encode()]).hex() == v['recipient']['address_commitment'],
       'address recipient commitment')

    p = v['pass']
    ok(p['message'] == 'sentinel-pass/v1|' + canon(p['body']), 'pass message')
    ok(p['body']['epoch'] == p['verify_at'] // 600 or p['body']['epoch'] + 1 == p['verify_at'] // 600, 'pass epoch is 600 s')
    ok(p['body']['recipient'] == v['recipient']['enrolled_commitment'], 'pass carries the enrolled commitment')
    ok(p256_verify(k['institution'], p['message'], p['sig']), 'pass signature verifies')
    ok(not p256_verify(k['institution'], p['message'] + ' ', p['sig']), 'control: a changed pass message does not verify')

    b = v['beacon']
    ok(norm_number(b['origin']) == b['normalized_origin'], 'number normalization')
    t = hmac_parts(K, [b'sentinel-beacon/v1', struct.pack('>Q', b['minute']), b['channel'].encode(), b['normalized_origin'].encode()])
    ok(t[:4].hex() == b['token'], 'beacon token is the first 4 bytes of the HMAC')
    fp = b['body']['fingerprints']
    chunks = [fp[i:i + 8] for i in range(0, len(fp), 8)]
    ok(len(fp) % 8 == 0 and chunks == sorted(set(chunks)) and b['token'] in chunks, 'fingerprints sorted, unique, token present')
    ok(b['body']['to_minute'] - b['body']['from_minute'] == 5, 'beacon window is 5 minutes back')
    ok(b['message'] == 'sentinel-beacon/v1|' + canon(b['body']), 'beacon message')
    ok(p256_verify(k['institution'], b['message'], b['sig']), 'beacon signature verifies')
    ok(not p256_verify(k['institution'], p['message'], b['sig']), 'control: a beacon signature is not a pass signature')

    ok(v['enrollment_uri'] == f'sentinel://enroll?v=1&i={inst}&k={K.hex()}', 'enrollment link')

    e = v['erasure_receipt']
    ok(e['message'] == 'sentinel-erasure-receipt/v1|' + canon(e['report']), 'erasure receipt message')
    ok('pre_erasure_nonzero' not in e['report'], 'fault-injection field absent from a normal report')
    ok(p256_verify(k['device'], e['message'], e['sig']), 'erasure receipt signature verifies')
    print(f'format vectors: {passed} checks passed (independent implementation of docs/FORMATS.md)')


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'crates/sentinel-core/testdata/format-vectors.json')

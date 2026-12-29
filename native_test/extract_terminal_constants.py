"""Extract build 6416 client constants from terminal64.exe without running it."""
import hashlib, json, os, struct, sys
import pefile
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtensionOID, ExtendedKeyUsageOID, NameOID

DEFAULT = r'D:\Projects\mt5_6416_probe\terminal64.exe'

def _cn(name):
    vals = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return vals[0].value if vals else None

def extract(path=DEFAULT):
    data = open(path, 'rb').read()
    pe = pefile.PE(path, fast_load=False)
    versions = {}
    if hasattr(pe, 'FileInfo'):
        for fi in pe.FileInfo:
            for fc in fi:
                if hasattr(fc, 'StringTable'):
                    for st in fc.StringTable:
                        for k, v in st.entries.items():
                            versions[k.decode(errors='replace')] = v.decode(errors='replace')
    file_version = versions.get('FileVersion', '')
    version = file_version.rsplit('.', 1)[-1] if file_version else ''
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    blob = data[dd.VirtualAddress:dd.VirtualAddress + dd.Size]
    length, revision, cert_type = struct.unpack_from('<IHH', blob, 0)
    certs = pkcs7.load_der_pkcs7_certificates(blob[8:length])
    signer = None
    for cert in certs:
        try:
            eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
            bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
            if not bc.ca and ExtendedKeyUsageOID.CODE_SIGNING in eku:
                signer = cert
                break
        except Exception:
            pass
    if signer is None:
        raise RuntimeError('code-signing leaf certificate not found')
    hello_id = bytes.fromhex('52ec3978fac915737cad7a5e3e0b52ce')
    fixed = bytes.fromhex('10194d51')
    hits = []
    pos = 0
    while True:
        i = data.find(fixed, pos)
        if i < 0:
            break
        hits.append(i)
        pos = i + 1
    return {
        'terminal_path': os.path.abspath(path),
        'terminal_sha256': hashlib.sha256(data).hexdigest(),
        'file_name': os.path.basename(path),
        'file_version': file_version,
        'version': version,
        'cert_company': _cn(signer.subject),
        'cert_issuer': _cn(signer.issuer),
        'cert_serial': format(signer.serial_number, '034x'),
        'cert_subject': signer.subject.rfc4514_string(),
        'cert_issuer_full': signer.issuer.rfc4514_string(),
        'hello_client_id_found_in_binary': data.find(hello_id) >= 0,
        'hello_client_id_hex': hello_id.hex(),
        'hello_fixed_10194d51_hex': '10194d51',
        'hello_fixed_10194d51_offsets': [hex(i) for i in hits],
        'hello_fixed_10194d51_rvas': [hex(pe.get_rva_from_offset(i)) for i in hits],
        'file_version_info': {k: v for k, v in versions.items() if k in ('FileVersion','ProductVersion','InternalName','FileDescription','CompanyName')},
    }

if __name__ == '__main__':
    print(json.dumps(extract(sys.argv[1] if len(sys.argv) > 1 else DEFAULT), indent=2))

"""AES-GCM, RSA-OAEP, fingerprints and safe key serialization."""
import base64, hashlib, json, os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


def b64e(data: bytes) -> str: return base64.b64encode(data).decode('ascii')
def b64d(value: str, limit=10_000_000) -> bytes:
    if not isinstance(value, str) or len(value) > limit * 2: raise ValueError('Invalid or oversized base64 field.')
    try: return base64.b64decode(value, validate=True)
    except Exception as exc: raise ValueError('Malformed base64 field.') from exc

def fingerprint(public_key) -> str:
    der=public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()

def generate_keypair(): return rsa.generate_private_key(public_exponent=65537,key_size=3072)
def public_pem(key) -> bytes:
    if hasattr(key,'public_key'): key=key.public_key()
    return key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
def load_public(data):
    key=serialization.load_pem_public_key(data)
    if not isinstance(key,rsa.RSAPublicKey) or key.key_size < 3072: raise ValueError('Expected an RSA public key of at least 3072 bits.')
    return key
def encrypted_private_pem(key,password: str) -> bytes:
    if not password or len(password)<10: raise ValueError('Use a private-key password of at least 10 characters.')
    return key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.BestAvailableEncryption(password.encode()))
def load_private(data,password):
    key=serialization.load_pem_private_key(data,password=password.encode() if password else None)
    if not isinstance(key,rsa.RSAPrivateKey) or key.key_size < 3072: raise ValueError('Expected an RSA private key of at least 3072 bits.')
    return key

def encrypt_message(plaintext: str, recipient_public):
    if not isinstance(plaintext,str) or not plaintext.strip(): raise ValueError('Message cannot be empty.')
    if len(plaintext.encode('utf8')) > 100_000: raise ValueError('Message exceeds 100 KB.')
    key=os.urandom(32); nonce=os.urandom(12); ident=__import__('uuid').uuid4().hex
    fp=fingerprint(recipient_public)
    metadata={'version':1,'message_id':ident,'recipient_fingerprint':fp,'algorithm':'AES-256-GCM','key_wrap':'RSA-OAEP-SHA256'}
    aad=json.dumps(metadata,sort_keys=True,separators=(',',':')).encode()
    combined=AESGCM(key).encrypt(nonce,plaintext.encode('utf8'),aad)
    wrapped=recipient_public.encrypt(key,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
    return {**metadata,'nonce':b64e(nonce),'wrapped_key':b64e(wrapped),'ciphertext':b64e(combined[:-16]),'tag':b64e(combined[-16:])}

def decrypt_message(package, private_key):
    validate_package(package)
    fp=fingerprint(private_key.public_key())
    if package['recipient_fingerprint'] != fp: raise ValueError('This private key does not match the intended recipient.')
    try:
        key=private_key.decrypt(b64d(package['wrapped_key'],4096),padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
        if len(key)!=32: raise ValueError('Recovered AES key has invalid size.')
        metadata={k:package[k] for k in ('version','message_id','recipient_fingerprint','algorithm','key_wrap')}
        aad=json.dumps(metadata,sort_keys=True,separators=(',',':')).encode()
        plain=AESGCM(key).decrypt(b64d(package['nonce'],12),b64d(package['ciphertext'],100_000)+b64d(package['tag'],16),aad)
        return plain.decode('utf8')
    except InvalidTag as exc: raise ValueError('Authentication failed: package metadata or message was altered.') from exc
    except (UnicodeDecodeError, Exception) as exc:
        if isinstance(exc,ValueError): raise
        raise ValueError('Unable to recover or authenticate this message.') from exc

def validate_package(p):
    required={'version','message_id','recipient_fingerprint','algorithm','key_wrap','nonce','wrapped_key','ciphertext','tag'}
    if not isinstance(p,dict) or set(p)!=required: raise ValueError('Malformed package: unexpected or missing fields.')
    if p['version']!=1 or p['algorithm']!='AES-256-GCM' or p['key_wrap']!='RSA-OAEP-SHA256': raise ValueError('Unsupported package version or algorithm.')
    if not isinstance(p['message_id'],str) or len(p['message_id'])!=32: raise ValueError('Invalid message identifier.')
    if not isinstance(p['recipient_fingerprint'],str) or len(p['recipient_fingerprint'])!=64: raise ValueError('Invalid recipient fingerprint.')
    if len(b64d(p['nonce'],12))!=12 or len(b64d(p['tag'],16))!=16: raise ValueError('Invalid nonce or authentication tag.')
    if len(b64d(p['wrapped_key'],4096))>4096: raise ValueError('Invalid wrapped key.')
    if len(b64d(p['ciphertext'],100_000))>100_000: raise ValueError('Message too large.')

def sha256_text(text): return hashlib.sha256(text.encode('utf8')).hexdigest()

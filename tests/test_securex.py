import io, json
import pytest
from PIL import Image
from cryptography.exceptions import InvalidTag
from crypto_utils import *
from steganography import embed,extract

def keys(): return generate_keypair()
def png(w=400,h=400):
 b=io.BytesIO();Image.new('RGB',(w,h),(120,80,30)).save(b,format='PNG');return b.getvalue()
def test_aes_gcm_roundtrip_and_bad_key():
 k=keys();p=encrypt_message('hello',k.public_key());assert decrypt_message(p,k)=='hello'
 wrong=keys()
 with pytest.raises(ValueError):decrypt_message(p,wrong)
def test_ciphertext_and_tag_tampering_rejected():
 k=keys();p=encrypt_message('hello',k.public_key());p['ciphertext']=b64e(bytes([b64d(p['ciphertext'])[0]^1])+b64d(p['ciphertext'])[1:])
 with pytest.raises(ValueError,match='Authentication'):decrypt_message(p,k)
 p=encrypt_message('hello',k.public_key());p['tag']=b64e(bytes([b64d(p['tag'])[0]^1])+b64d(p['tag'])[1:])
 with pytest.raises(ValueError,match='Authentication'):decrypt_message(p,k)
def test_rsa_wrap_wrong_key_and_fingerprint():
 a,b=keys(),keys(); p=encrypt_message('secret',a.public_key());assert decrypt_message(p,a)=='secret'
 assert fingerprint(a.public_key())==fingerprint(a.public_key())
 with pytest.raises(ValueError):decrypt_message(p,b)
def test_key_serialization_password():
 k=keys();data=encrypted_private_pem(k,'very-long-password');assert load_private(data,'very-long-password').key_size==3072
 with pytest.raises(Exception):load_private(data,'wrong-password')
def test_lsb_roundtrip_capacity_and_bad_image():
 k=keys();p=encrypt_message('secret',k.public_key());stego=embed(png(),p);assert extract(stego)==p
 with pytest.raises(ValueError,match='capacity'):embed(png(1,1),p)
 with pytest.raises(ValueError):extract(b'not png')
def test_corrupted_payload_rejected():
 k=keys();p=encrypt_message('secret',k.public_key());data=bytearray(embed(png(),p));im=Image.open(io.BytesIO(data)).convert('RGB');px=bytearray(im.tobytes());px[0]^=1;b=io.BytesIO();Image.frombytes('RGB',im.size,bytes(px)).save(b,format='PNG')
 with pytest.raises(ValueError):extract(b.getvalue())
def test_end_to_end_metadata_tampering_no_plaintext():
 k=keys();p=encrypt_message('classified',k.public_key());s=embed(png(),p);assert decrypt_message(extract(s),k)=='classified'
 p['message_id']='0'*32
 with pytest.raises(ValueError):decrypt_message(p,k)
 p=encrypt_message('classified',k.public_key());p['recipient_fingerprint']='0'*64
 with pytest.raises(ValueError):decrypt_message(p,k)

def test_api_never_returns_plaintext_on_authentication_failure():
    from app import app
    k=keys(); p=encrypt_message('never reveal me',k.public_key())
    raw=bytearray(b64d(p['ciphertext']));raw[0]^=1;p['ciphertext']=b64e(raw)
    stego=embed(png(),p); priv=encrypted_private_pem(k,'very-secure-password')
    client=app.test_client()
    response=client.post('/api/extract-decrypt',data={
        'image':(io.BytesIO(stego),'altered.png'),
        'private_key':(io.BytesIO(priv),'private.pem'),
        'password':'very-secure-password'},content_type='multipart/form-data')
    assert response.status_code==400
    assert b'never reveal me' not in response.data
    assert 'message' not in response.get_json()

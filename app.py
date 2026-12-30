import io, json, os
from flask import Flask, jsonify, render_template, request, send_file
from cryptography.hazmat.primitives import serialization
from crypto_utils import (generate_keypair,public_pem,load_public,encrypted_private_pem,load_private,
                          fingerprint,encrypt_message,decrypt_message,sha256_text,b64d,validate_package)
from steganography import embed,extract

app=Flask(__name__); app.config['MAX_CONTENT_LENGTH']=13*1024*1024
@app.errorhandler(413)
def too_large(_): return jsonify(error='Upload exceeds the 12 MB limit.'),413
@app.errorhandler(Exception)
def safe_error(exc):
    if isinstance(exc,ValueError): return jsonify(error=str(exc)),400
    app.logger.error('Unhandled request error: %s',type(exc).__name__)
    return jsonify(error='Request could not be completed. Check the supplied files and fields.'),500
@app.get('/')
def home(): return render_template('index.html')
@app.get('/send')
def send_page(): return render_template('send.html')
@app.get('/receive')
def receive_page(): return render_template('receive.html')
@app.get('/keys')
def keys_page(): return render_template('keys.html')
@app.get('/lab')
def lab_page(): return render_template('lab.html')
@app.post('/api/keygen')
def keygen():
    key=generate_keypair()
    return jsonify(public_key=public_pem(key).decode(),encrypted_private_key=encrypted_private_pem(key,request.json.get('password','')).decode(),fingerprint=fingerprint(key.public_key()))
@app.post('/api/key-info')
def key_info():
    pub=load_public(request.files['public_key'].read(100_000)); return jsonify(fingerprint=fingerprint(pub),key_size=pub.key_size)
@app.post('/api/encrypt-hide')
def encrypt_hide():
    pub=load_public(request.files['public_key'].read(100_000)); package=encrypt_message(request.form.get('message',''),pub)
    stego=embed(request.files['image'].read(),package)
    response=send_file(io.BytesIO(stego),mimetype='image/png',as_attachment=False,download_name='securex-stego.png')
    response.headers['X-SecureX-Message-ID']=package['message_id']
    return response
@app.post('/api/extract-decrypt')
def extract_decrypt():
    pkg=extract(request.files['image'].read()); key=load_private(request.files['private_key'].read(100_000),request.form.get('password',''))
    plaintext=decrypt_message(pkg,key)
    return jsonify(success=True,message=plaintext,message_id=pkg['message_id'],recipient_fingerprint=pkg['recipient_fingerprint'],status='AES-GCM authenticated; plaintext is verified.')
@app.post('/api/hash')
def hash_api():
    d=request.get_json(force=True); a=d.get('text',''); b=d.get('compare','')
    if len(a)>1_000_000 or len(b)>1_000_000: raise ValueError('Text input is too large.')
    return jsonify(hash=sha256_text(a),compare_hash=sha256_text(b),equal=sha256_text(a)==sha256_text(b))
@app.post('/api/lab/encrypt')
def lab_encrypt():
    pub=load_public(request.files['public_key'].read(100_000)); pkg=encrypt_message(request.form.get('message',''),pub)
    return jsonify(package=pkg)
@app.post('/api/lab/decrypt')
def lab_decrypt():
    p=request.get_json(force=True).get('package'); key=load_private(b64d(request.json.get('private_key'),100_000),request.json.get('password',''))
    return jsonify(success=True,message=decrypt_message(p,key))
@app.post('/api/lab/tamper')
def lab_tamper():
    p=request.get_json(force=True).get('package'); validate_package(p)
    raw=bytearray(b64d(p['ciphertext']));
    if not raw: raise ValueError('Empty ciphertext cannot be tampered with.')
    raw[0]^=1; p['ciphertext']=__import__('base64').b64encode(raw).decode(); return jsonify(package=p)
@app.post('/api/lab/embed')
def lab_embed():
    p=request.get_json(force=True).get('package'); validate_package(p)
    return send_file(io.BytesIO(embed(request.files['image'].read(),p)),mimetype='image/png',download_name='securex-lab.png')
@app.post('/api/lab/extract')
def lab_extract(): return jsonify(package=extract(request.files['image'].read()))
if __name__=='__main__': app.run(debug=False,port=int(os.environ.get('PORT','5000')))


"""Versioned SecureX framing and RGB LSB (one bit per channel) PNG embedding."""
import json, struct
from io import BytesIO
from PIL import Image, UnidentifiedImageError
MAGIC=b'SECUREX1'; MAX_IMAGE=12*1024*1024; MAX_PAYLOAD=100_000

def _image(data):
    if len(data)>MAX_IMAGE: raise ValueError('Image is larger than the 12 MB limit.')
    try:
        im=Image.open(BytesIO(data))
        if im.format!='PNG': raise ValueError('Please upload a PNG image; lossy formats destroy hidden data.')
        im.load()
        if im.width*im.height>12_000_000: raise ValueError('Image dimensions exceed the pixel limit.')
        return im.convert('RGB')
    except (UnidentifiedImageError,OSError) as exc: raise ValueError('The uploaded file is not a valid PNG image.') from exc

def encode_payload(payload):
    raw=json.dumps(payload,sort_keys=True,separators=(',',':')).encode()
    if len(raw)>MAX_PAYLOAD: raise ValueError('Protected message package is too large.')
    return MAGIC+struct.pack('!I',len(raw))+raw

def embed(image_data,payload):
    im=_image(image_data); frame=encode_payload(payload); bits=len(frame)*8
    if bits>im.width*im.height*3: raise ValueError(f'Image capacity is insufficient: need {bits} bits, have {im.width*im.height*3}.')
    pixels=bytearray(im.tobytes())
    for n in range(bits): pixels[n]=(pixels[n]&254)|((frame[n//8]>>(7-n%8))&1)
    out=Image.frombytes('RGB',im.size,bytes(pixels)); buf=BytesIO(); out.save(buf,format='PNG',optimize=False)
    return buf.getvalue()

def extract(image_data):
    im=_image(image_data); data=im.tobytes(); cap=len(data)
    if cap<96: raise ValueError('Image is too small to contain a SecureX header.')
    def read(start,count):
        out=bytearray((count+7)//8)
        for j in range(count): out[j//8]|=(data[start+j]&1)<<(7-j%8)
        return bytes(out)
    header=read(0,96)
    if header[:8]!=MAGIC: raise ValueError('No SecureX payload found in this image.')
    length=struct.unpack('!I',header[8:])[0]
    if not 2<=length<=MAX_PAYLOAD: raise ValueError('Invalid payload length in image.')
    total=(12+length)*8
    if total>cap: raise ValueError('Payload is truncated or image data was modified.')
    raw=read(96,length*8)
    try:
        p=json.loads(raw.decode('utf8'))
        if not isinstance(p,dict): raise ValueError()
        from crypto_utils import validate_package
        validate_package(p); return p
    except Exception as exc: raise ValueError('Hidden payload is corrupted or malformed.') from exc

import base64
import codecs
import json
import random
import string
import urllib3
import requests
from flask import Flask, jsonify, request
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

HEX_KEY = bytes.fromhex(
    "32656534343831396539623435393838343531343130363762323831363231383734643064356437616639643866376530306331653534373135623764316533"
)

REGION_LANG = {
    "ME": "ar", "IND": "hi", "ID": "id", "VN": "vi",
    "TH": "th", "BD": "bn", "PK": "ur", "TW": "zh",
    "CIS": "ru", "SAC": "es", "BR": "pt"
}

def generate_user_agent():
    devices = ["SM-A525F", "Poco X3 Pro", "Redmi Note 12", "Pixel 7 Pro", "Galaxy S23"]
    androids = ["11", "12", "13", "14"]
    regions = ["HK", "ID", "SG", "MY", "PH", "TH", "VN"]
    versions = ["4.0.39", "4.0.40", "4.0.41", "4.0.42"]
    return f"GarenaMSDK/{random.choice(versions)}({random.choice(devices)};Android {random.choice(androids)};en;{random.choice(regions)};)"

def generate_random_ip():
    return f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"

def generate_custom_password(prefix):
    random_part = ''.join(random.choices(string.ascii_uppercase + string.digits, k=5))
    return f"{prefix}{random_part}"

def generate_random_name(prefix):
    chars = list(string.ascii_letters)
    random_str = ''.join(random.choices(chars, k=8))
    return f"{prefix}_{random_str}"

def encode_varint(n):
    if n < 0: return b''
    result = []
    while True:
        byte = n & 0x7F
        n >>= 7
        if n: byte |= 0x80
        result.append(byte)
        if not n: break
    return bytes(result)

def create_proto_field(field_num, value):
    if isinstance(value, int):
        header = (field_num << 3) | 0
        return encode_varint(header) + encode_varint(value)
    elif isinstance(value, (str, bytes)):
        encoded_val = value.encode() if isinstance(value, str) else value
        header = (field_num << 3) | 2
        return encode_varint(header) + encode_varint(len(encoded_val)) + encoded_val
    return b''

def build_proto(fields):
    return b''.join(create_proto_field(k, v) for k, v in fields.items())

def aes_encrypt(hex_data):
    data = bytes.fromhex(hex_data)
    aes_key = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
    iv = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(data, AES.block_size))

def encrypt_api(plain_hex):
    plain = bytes.fromhex(plain_hex)
    aes_key = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
    iv = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(plain, AES.block_size)).hex()

def register_process(region="ID", name_prefix="RN", pass_prefix="RN"):
    session = requests.Session()
    ua = generate_user_agent()
    fake_ip = generate_random_ip()
    password = generate_custom_password(pass_prefix)

    # 1. Register Guest
    url_reg = "https://100067.connect.garena.com/api/v2/oauth/guest:register"
    headers = {
        "User-Agent": ua,
        "Accept": "application/json",
        "Content-Type": "application/json; charset=utf-8",
        "X-Forwarded-For": fake_ip,
        "X-Real-IP": fake_ip,
    }
    payload = {"app_id": 100067, "client_type": 2, "password": password, "source": 2}
    
    res = session.post(url_reg, headers=headers, json=payload, timeout=5, verify=False)
    res_data = res.json()
    if "data" not in res_data or "uid" not in res_data["data"]:
        return {"success": False, "error": "Guest registration failed"}

    uid = res_data["data"]["uid"]

    # 2. Grant Token
    url_token = "https://100067.connect.garena.com/oauth/guest/token/grant"
    body_token = {
        "uid": uid,
        "password": password,
        "response_type": "token",
        "client_type": "2",
        "client_secret": HEX_KEY,
        "client_id": "100067"
    }
    res_tok = session.post(url_token, headers=headers, data=body_token, timeout=5, verify=False)
    tok_data = res_tok.json()

    if "open_id" not in tok_data or "access_token" not in tok_data:
        return {"success": False, "error": "Token grant failed"}

    open_id = tok_data["open_id"]
    access_token = tok_data["access_token"]

    # 3. Major Register
    keystream = [0x30,0x30,0x30,0x32,0x30,0x31,0x37,0x30,0x30,0x30,0x30,0x30,0x32,0x30,0x31,0x37,0x30,0x30,0x30,0x30,0x30,0x32,0x30,0x31,0x37,0x30,0x30,0x30,0x30,0x30,0x32,0x30]
    encoded = "".join([chr(ord(open_id[i]) ^ keystream[i % len(keystream)]) for i in range(len(open_id))])
    field = codecs.decode(''.join(c if 32 <= ord(c) <= 126 else f'\\u{ord(c):04x}' for c in encoded), 'unicode_escape').encode('latin1')

    url_maj = "https://loginbp.ggblueshark.com/MajorRegister"
    account_name = generate_random_name(name_prefix)
    lang_code = REGION_LANG.get(region.upper(), "en")
    
    proto_payload = {1: account_name, 2: access_token, 3: open_id, 5: 102000007, 6: 4, 7: 1, 13: 1, 14: field, 15: lang_code, 16: 1, 17: 1}
    encrypted_payload = aes_encrypt(build_proto(proto_payload).hex())

    headers_maj = {
        "User-Agent": ua,
        "Content-Type": "application/x-www-form-urlencoded",
        "ReleaseVersion": "OB54",
        "X-Forwarded-For": fake_ip,
    }
    session.post(url_maj, headers=headers_maj, data=encrypted_payload, verify=False, timeout=5)

    return {
        "success": True,
        "account_details": {
            "uid": str(uid),
            "password": password,
            "name": account_name,
            "region": region,
            "status": "success"
        }
    }

@app.route('/', methods=['GET'])
@app.route('/api/gen_status', methods=['GET'])
def index():
    region = request.args.get('region', 'ID')
    name_prefix = request.args.get('name_prefix', 'RN')
    pass_prefix = request.args.get('pass_prefix', 'RN')

    result = register_process(region=region, name_prefix=name_prefix, pass_prefix=pass_prefix)
    return jsonify(result)

if __name__ == '__main__':
    app.run(debug=True)

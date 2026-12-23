from flask import Flask, request, jsonify, make_response
import requests
import binascii
import jwt
import urllib3
import json
import base64
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from google.protobuf import descriptor as _descriptor
from google.protobuf import descriptor_pool as _descriptor_pool
from google.protobuf import symbol_database as _symbol_database
from google.protobuf.internal import builder as _builder


DEFAULT_REGION = "IND"

# ==================== AES CONSTANTS ====================

AES_KEY = bytes([52, 62, 33, 63, 68, 77, 70, 42, 52, 85, 43, 58, 84, 36, 46, 52]) 
AES_IV = bytes([116, 114, 117, 49, 42, 101, 78, 33, 116, 73, 67, 46, 98, 125, 106, 126]) 

def encrypt_data(data_bytes):
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    padded = pad(data_bytes, AES.block_size)
    return cipher.encrypt(padded)

# ==================== UID/PASSWORD -> JWT (API) ====================

def get_jwt_from_uid_password_api(uid, password):
    """Get JWT directly using the star-jwt-gen API"""
    url = f"https://ff-jwt-gen-apis.lovable.app/api/public/token?uid={uid}&password={password}"
    try:
        
        response = requests.get(url, timeout=25)
        response.raise_for_status()
        data = response.json()
        

        if "token" in data:
            jwt_token = data["token"]
            try:
                decoded = jwt.decode(jwt_token, options={"verify_signature": False})
                account_id = str(decoded.get("account_id"))
                nickname = decoded.get("nickname")
                region = decoded.get("lock_region") or decoded.get("noti_region") or decoded.get("region") or DEFAULT_REGION
                
                return jwt_token, account_id, nickname, region
            except Exception as e:
                
                return jwt_token, uid, "Unknown", DEFAULT_REGION
        else:
            error_msg = data.get("error", "No token in response")
            
            return None, None, None, None
    except Exception as e:
        
        return None, None, None, None

# ==================== ACCESS TOKEN -> JWT (NEW API Method) ====================

def get_jwt_from_access_token(access_token):
    """Convert access token to JWT using the ff-jwt-gen-api"""
    url = f"https://ff-jwt-gen-apis.lovable.app/api/public/token?access_token={access_token}"
    try:
        
        response = requests.get(url, timeout=25)
        response.raise_for_status()
        data = response.json()
        

        if not data.get("success") or "token" not in data:
            error_msg = data.get("error", "No token in response")
            
            return None, None, None

        jwt_token = data["token"]
        account_uid = str(data.get("account_uid") or "")
        region = data.get("region") or DEFAULT_REGION

        # Fallback: try decoded payload if account_uid missing
        if not account_uid:
            try:
                decoded = jwt.decode(jwt_token, options={"verify_signature": False})
                account_uid = str(decoded.get("account_id"))
                region = decoded.get("lock_region") or decoded.get("noti_region") or region
            except:
                pass
                

        
        return jwt_token, account_uid, region

    except Exception as e:
        
        return None, None, None

# ==================== REGION CONFIGURATION ====================

MIDDLE_EAST_REGIONS = [
    "EUROPE", "MIDDLEEAST", "MIDDLE_EAST", "ME", "DUBAI", "UAE", "SAUDI",
    "SAUDIARABIA", "KSA", "EGYPT", "EG", "TURKEY", "TR", "IRAQ", "IQ",
    "QATAR", "QA", "KUWAIT", "KW", "OMAN", "OM", "BAHRAIN", "BH", "PAKISTAN", "PK"
]

REGION_ALIASES = {
    "EUROPE": "ME", "MIDDLEEAST": "ME", "DUBAI": "ME", "UAE": "ME",
    "SAUDI": "ME", "EGYPT": "ME", "TURKEY": "ME", "PAKISTAN": "ME", "PK": "ME",
    "ASIA": "SG", "SOUTHAMERICA": "BR", "NORTH_AMERICA": "NA"
}

REGION_MAP = {
    "IND": {"update_url": "https://clientbp.freefireind.in/UpdateSocialBasicInfo"},
    "ME": {"update_url": "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo"},
    "BD": {"update_url": "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo"},
    "PK": {"update_url": "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo"},
    "TW": {"update_url": "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo"},
    "TH": {"update_url": "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo"},
    "VN": {"update_url": "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo"},
    "ID": {"update_url": "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo"},
    "RU": {"update_url": "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo"},
    "EU": {"update_url": "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo"},
    "SG": {"update_url": "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo"},
    "BR": {"update_url": "https://client.us.freefiremobile.com/UpdateSocialBasicInfo"},
    "SAC": {"update_url": "https://client.us.freefiremobile.com/UpdateSocialBasicInfo"},
    "NA": {"update_url": "https://client.us.freefiremobile.com/UpdateSocialBasicInfo"},
}

FREEFIRE_VERSION = "OB56"

# ✅ BIO / UpdateSocialBasicInfo Headers
BIO_HEADERS = {
    "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
    "Accept": "*/*",
    "Accept-Encoding": "deflate, gzip",
    "X-Ga-Sv": "1789534056",
    "Authorization": "Bearer ",
    "X-Ga": "v1 1",
    "Releaseversion": FREEFIRE_VERSION,
    "Content-Type": "application/x-www-form-urlencoded",
    "X-Unity-Version": "2018.4.12f1",
}

# ==================== PROTOBUF: BioData ====================

_sym_db = _symbol_database.Default()

DESCRIPTOR = _descriptor_pool.Default().AddSerializedFile(
b'\n\ndata.proto"\xbb\x01\n\x04\x44\x61ta\x12\x0f\n\x07\x66ield_2\x18\x02 \x01(\x05\x12\x1e\n\x07\x66ield_5\x18\x05 \x01(\x0b\x32\r.EmptyMessage\x12\x1e\n\x07\x66ield_6\x18\x06 \x01(\x0b\x32\r.EmptyMessage\x12\x0f\n\x07\x66ield_8\x18\x08 \x01(\t\x12\x0f\n\x07\x66ield_9\x18\t \x01(\x05\x12\x1f\n\x08\x66ield_11\x18\x0b \x01(\x0b\x32\r.EmptyMessage\x12\x1f\n\x08\x66ield_12\x18\x0c \x01(\x0b\x32\r.EmptyMessage"\x0e\n\x0c\x45mptyMessageb\x06proto3'
)

_globals = globals()
_builder.BuildMessageAndEnumDescriptors(DESCRIPTOR, _globals)
_builder.BuildTopDescriptorsAndMessages(DESCRIPTOR, 'data1_pb2', _globals)

BioData = _sym_db.GetSymbol('Data')
EmptyMessage = _sym_db.GetSymbol('EmptyMessage')

# ==================== HELPERS ====================

def decode_jwt_full(token):
    try:
        decoded = jwt.decode(token, options={"verify_signature": False})
        nickname = decoded.get("nickname")
        # Try base64 decode (FreeFire encodes nickname)
        if nickname:
            try:
                decoded_nick = base64.b64decode(nickname).decode("utf-8", errors="ignore")
                if decoded_nick and decoded_nick.isprintable():
                    nickname = decoded_nick
            except Exception:
                pass
        return {
            "uid": str(decoded.get("account_id")),
            "name": nickname,
            "region": (decoded.get("lock_region") or decoded.get("noti_region") or decoded.get("region") or "").upper(),
            "country": decoded.get("country_code")
        }
    except Exception:
        return None

def map_region(jwt_region):
    if not jwt_region:
        return DEFAULT_REGION
    jwt_region = jwt_region.upper()
    if jwt_region in REGION_MAP:
        return jwt_region
    if jwt_region in REGION_ALIASES:
        return REGION_ALIASES[jwt_region]
    return DEFAULT_REGION

def _add_region_param(url, region):
    parts = urlparse(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q["region"] = region
    return urlunparse((parts.scheme, parts.netloc, parts.path, parts.params, urlencode(q), parts.fragment))

def get_region_urls(region):
    region = region.upper() if region else DEFAULT_REGION
    if region not in REGION_MAP:
        region = DEFAULT_REGION
    update_url = _add_region_param(REGION_MAP[region]["update_url"], region)
    return region, update_url

def upload_bio_request(jwt_token, bio_text, update_url):
    try:
        data = BioData()
        data.field_2 = 17
        data.field_5.CopyFrom(EmptyMessage())
        data.field_6.CopyFrom(EmptyMessage())
        data.field_8 = bio_text
        data.field_9 = 1
        data.field_11.CopyFrom(EmptyMessage())
        data.field_12.CopyFrom(EmptyMessage())

        data_bytes = data.SerializeToString()
        encrypted = encrypt_data(data_bytes)

        headers = BIO_HEADERS.copy()
        headers["Authorization"] = f"Bearer {jwt_token}"

        resp = requests.post(update_url, headers=headers, data=encrypted, verify=False, timeout=15)

        status = "✅ Success" if resp.status_code == 200 else "❌ Failed"
        return {
            "status": status,
            "code": resp.status_code,
            "server_response": binascii.hexlify(resp.content).decode()
        }
    except Exception as e:
        return {"status": str(e), "code": 500, "server_response": ""}

# ==================== MAIN ROUTE ====================


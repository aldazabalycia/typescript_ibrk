import random
import base64
import requests
from datetime import datetime
from urllib.parse import quote, quote_plus
from Crypto.Cipher import PKCS1_v1_5 as PKCS1_v1_5_Cipher
from Crypto.Signature import PKCS1_v1_5 as PKCS1_v1_5_Signature
from Crypto.Hash import SHA256, SHA1, HMAC
from Crypto.PublicKey import RSA
from Crypto.Util.asn1 import DerSequence
from Crypto.Util.number import bytes_to_long

# Read access token and secret from claves.txt
def read_claves():
    claves = {}
    with open('.env', 'r') as f:
        for line in f:
            if '=' in line:
                key, value = line.strip().split('=', 1)
                claves[key] = value
    return claves

# Load the credentials
claves = read_claves()
ACCESS_TOKEN = claves.get('OAUTH_TOKEN')
ACCESS_TOKEN_SECRET = claves.get('TOKEN_SECRET')
BASE_URL = "https://api.ibkr.com"
CONSUMER_KEY = claves.get('CONSUMER_KEY')

# Generate a random 256-bit integer.
dh_random = random.getrandbits(256)

# Read DH parameters from PEM file
def read_dh_params(pem_file):
    with open(pem_file, 'r') as f:
        pem_content = f.read()
    
    # Remove PEM headers and decode base64
    lines = pem_content.strip().split('\n')
    if lines[0] == '-----BEGIN DH PARAMETERS-----':
        # Remove header and footer
        data_lines = lines[1:-1]
        # Join and decode base64
        data = base64.b64decode(''.join(data_lines))
        
        # Parse ASN.1 structure
        der = DerSequence()
        der.decode(data)
        
        # DH parameters are typically [p, g] where p is prime and g is generator
        if len(der) >= 2:
            dh_prime = der[0]  # p (prime)
            dh_generator = der[1]  # g (generator)
            return dh_prime, dh_generator
    
    raise ValueError("Invalid DH parameters format")

# Read DH parameters
dh_prime, dh_generator = read_dh_params("./dhparam.pem")

# Compute the Diffie-Hellman challenge:
# generator ^ dh_random % dh_prime
# Note that IB always uses generator = 2.
# Convert result to hex and remove leading 0x chars.
dh_challenge = hex(pow(base=dh_generator, exp=dh_random, mod=dh_prime))[2:]
# --------------------------------
# Generate LST request signature.
# --------------------------------

# Replace with path to private encryption key file.
with open("./private_encryption.pem", "r") as f:
    encryption_key = RSA.importKey(f.read())



# Generate the base string prepend for the OAuth signature:
#   Decrypt the access token secret bytestring using private encryption
#   key as RSA key and PKCS1v1.5 padding.
#   Prepend is the resulting bytestring converted to hex str.
bytes_decrypted_secret = PKCS1_v1_5_Cipher.new(
    key=encryption_key
    ).decrypt(
        ciphertext=base64.b64decode(ACCESS_TOKEN_SECRET), 
        sentinel=None,
        )
prepend = bytes_decrypted_secret.hex()

# Put prepend at beginning of base string str.
base_string = prepend
# Elements of the LST request so far.
method = 'POST'
url = f'{BASE_URL}/v1/api/oauth/live_session_token'
oauth_params = {
    "oauth_consumer_key": CONSUMER_KEY,
    "oauth_nonce": hex(random.getrandbits(128))[2:],
    "oauth_timestamp": str(int(datetime.now().timestamp())),
    "oauth_token": ACCESS_TOKEN,
    "oauth_signature_method": "RSA-SHA256",
    "diffie_hellman_challenge": dh_challenge,
}


# Combined param key=value pairs must be sorted alphabetically by key
# and ampersand-separated.
params_string = "&".join([f"{k}={v}" for k, v in sorted(oauth_params.items())])

# Base string = method + url + sorted params string, all URL-encoded.
base_string += f"{method}&{quote_plus(url)}&{quote(params_string)}"

# Convert base string str to bytestring.
encoded_base_string = base_string.encode("utf-8")
# Generate SHA256 hash of base string bytestring.
sha256_hash = SHA256.new(data=encoded_base_string)

with open("./private_signature.pem", "r") as f:
    signature_key = RSA.importKey(f.read())

# Generate bytestring PKCS1v1.5 signature of base string hash.
# RSA signing key is private signature key.
bytes_pkcs115_signature = PKCS1_v1_5_Signature.new(
    rsa_key=signature_key
    ).sign(msg_hash=sha256_hash)

# Generate str from base64-encoded bytestring signature.
b64_str_pkcs115_signature = base64.b64encode(bytes_pkcs115_signature).decode("utf-8")

# URL-encode the base64 signature str and add to oauth params dict.
oauth_params['oauth_signature'] = quote_plus(b64_str_pkcs115_signature)

# Oauth realm param omitted from signature, added to header afterward.
oauth_params["realm"] = "limited_poa"

# Assemble oauth params into auth header value as comma-separated str.
# Put realm first, then sort the rest alphabetically
sorted_params = sorted(oauth_params.items())
realm_item = None
other_params = []

for k, v in sorted_params:
    if k == "realm":
        realm_item = (k, v)
    else:
        other_params.append((k, v))

if realm_item:
    sorted_params = [realm_item] + other_params

oauth_header = "OAuth " + ", ".join([f'{k}="{v}"' for k, v in sorted_params])

# Create dict for LST request headers including OAuth Authorization header.
headers = {"Authorization": oauth_header}

# Add User-Agent header, required for all requests. Can have any value.
headers["User-Agent"] = "python/3.11"

# Prepare and send request to /live_session_token, print request and response.

lst_request = requests.post(url=url, headers=headers)


# Check if request returned 200, proceed to compute LST if true, exit if false.
if not lst_request.ok:
    print(f"ERROR: Request to /live_session_token failed. Status code: {lst_request.status_code}")
    print(f"Response: {lst_request.text}")
    raise SystemExit(0)

# Script not exited, proceed to compute LST.
response_data = lst_request.json()
dh_response = response_data["diffie_hellman_response"]
lst_signature = response_data["live_session_token_signature"]
lst_expiration = response_data["live_session_token_expiration"]

prepend_bytes = bytes.fromhex(prepend)

B = int(dh_response, 16)
a = dh_random
p = dh_prime
K = pow(B, a, p)

# Generate hex string representation of integer K.
hex_str_K = hex(K)[2:]

# If hex string K has odd number of chars, add a leading 0, because all Python hex bytes must contain two hex digits  (0x01 not 0x1).
if len(hex_str_K) % 2:
    print("adding leading 0 for even number of chars")
    hex_str_K = "0" + hex_str_K

# Generate hex bytestring from hex string K.
hex_bytes_K = bytes.fromhex(hex_str_K)

# Prepend a null byte to hex bytestring K if lacking sign bit.
if len(bin(K)[2:]) % 8 == 0:
    hex_bytes_K = bytes(1) + hex_bytes_K

bytes_hmac_hash_K = HMAC.new(key=hex_bytes_K, msg=prepend_bytes, digestmod=SHA1).digest()
# The computed LST is the base64-encoded HMAC hash of the hex prepend bytestring. Converted here to str.
computed_lst = base64.b64encode(bytes_hmac_hash_K).decode("utf-8")

# Generate hex-encoded str HMAC hash of consumer key bytestring.
# Hash key is base64-decoded LST bytestring, method is SHA1.
hex_str_hmac_hash_lst = HMAC.new(
    key=base64.b64decode(computed_lst),
    msg=CONSUMER_KEY.encode("utf-8"),
    digestmod=SHA1,
).hexdigest()

# If our hex hash of our computed LST matches the LST signature received in response, we are successful.
if hex_str_hmac_hash_lst == lst_signature:
    live_session_token = computed_lst
    print("Live session token computation and validation successful.")
    print(f"LST: {live_session_token}; expires: {datetime.fromtimestamp(lst_expiration/1000)}\n")
else:
    print(f"ERROR: LST validation failed.")


oauth_params = {
    "oauth_consumer_key": CONSUMER_KEY,
    "oauth_nonce": hex(random.getrandbits(128))[2:],
    "oauth_signature_method": "HMAC-SHA256",
    "oauth_timestamp": str(int(datetime.now().timestamp())),
    "oauth_token": ACCESS_TOKEN,
}

params_string = "&".join([f"{k}={v}" for k, v in sorted(oauth_params.items())])
method = 'GET'
url = f'{BASE_URL}/v1/api/portfolio/accounts'
base_string = f"{method}&{quote_plus(url)}&{quote(params_string)}"
encoded_base_string = base_string.encode("utf-8")

# Generate bytestring HMAC hash of base string bytestring.
# Hash key is base64-decoded LST bytestring, method is SHA256.
bytes_hmac_hash = HMAC.new(
    key=base64.b64decode(live_session_token), 
    msg=base_string.encode("utf-8"),
    digestmod=SHA256
    ).digest()

# Generate str from base64-encoded bytestring hash.
b64_str_hmac_hash = base64.b64encode(bytes_hmac_hash).decode("utf-8")

# URL-encode the base64 hash str and add to oauth params dict.
oauth_params["oauth_signature"] = quote_plus(b64_str_hmac_hash)
# Oauth realm param omitted from signature, added to header afterward.
oauth_params["realm"] = "limited_poa"

# Assemble oauth params into auth header value as comma-separated str.
oauth_header = "OAuth " + ", ".join([f'{k}="{v}"' for k, v in sorted(oauth_params.items())])

# Create dict for LST request headers including OAuth Authorization header.
headers = {"Authorization": oauth_header, "User-Agent": "python/3.11", "Accept": "*/*", "Accept-Encoding": "gzip,deflate", "Connection": "keep-alive", "Host": "api.ibkr.com"}

# Prepare and send request to /portfolio/accounts, print request and response.
accounts_request = requests.get(url=url, headers=headers)


print(accounts_request.text)
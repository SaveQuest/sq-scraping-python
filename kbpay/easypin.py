import requests

UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1"
DEF_HDR = {"User-Agent": UA}


import base64
import json
from common import *
import re, os


USERID = ""
FP = base64.b64encode(os.urandom(32)).decode('utf-8')
print(FP)

PIN = "010101"
PIN_INTERVAL = 5

USERNAME = ""
USER_SSNO1 = ""
USER_SSNO2 = ""
PHONE_NO = ""

AUTH_TYPE = {"authPin": "0", "authPattern": "1", "authFingerprint": "2"}

if __name__ == "__main__":
    s = requests.Session()
    s.headers.update(DEF_HDR)

    s.get("https://m.kbcard.com/CMN/DVIEW/MOBMCXOHMLGC0032")
    r = s.post(
        "https://m.kbcard.com/CMN/API/MODMCXHIACMC0014?isAjax=Y&isNoFrame=Y&responseContentType=json&mainCC=a&smsAttackCheck=Y",
        data={
            "userNm1": USERNAME,
            "smsUserSsno1": USER_SSNO1,
            "smsUserSsno2": USER_SSNO2,
            "phoneNo": PHONE_NO,
            "telCom": "2",
            "orderType": "2",
            "selfCertnResnNo": "15",
        },
    ).json()
    print(r)
    assert r["errorcode"] == "0000"

    r = s.post(
        "https://m.kbcard.com/CMN/API/MODMCXHIACMC0014?isAjax=Y&isNoFrame=Y&responseContentType=json&mainCC=b",
        data={
            "userNm1": USERNAME,
            "smsUserSsno1": USER_SSNO1,
            "smsUserSsno2": USER_SSNO2,
            "phoneNo": PHONE_NO,
            "telCom": "1",
            "orderType": "2",
            "selfCertnResnNo": "15",
            "cphnCertnNo": input("> "),
        },
    ).json()
    assert r["errorcode"] == "0000"

    r = s.get("https://m.kbcard.com/CMN/DVIEW/MOBMCXOHMLGC0032?mainCC=a&isMberJoin=N")

    NICK = re.findall(r"var nickName = '(.*?)';", r.text)[0]
    print(NICK)

    r = s.post(
        "https://m.kbcard.com/CMN/API/MOBMCXOBCZZC0017?responseContentType=json",
        json={
            "authType": AUTH_TYPE["authPin"],
            "fingerPrint": FP,
            "msgCode": "REQRID",
            "userId": USERID,
        },
    ).json()
    print(r)

    RID = base64.b64decode(r["rid"])
    SEED1 = base64.b64decode(r["seed1"])

    OBFSCATED_PIN = obfscate_pin(PIN.encode(), PIN_INTERVAL)

    ecc_key = derive_ecc_key(RID, OBFSCATED_PIN, SEED1)

    vk: VerifyingKey = ecc_key.get_verifying_key()
    pubKey = vk.to_string(encoding="uncompressed")
    signedData = ecc_sign_data(ecc_key, RID + pubKey + base64.b64decode(FP))

    randData = generate_pin_rand_data()
    pin_key = derive_pin_key(randData)

    DATA = {
        "signedData": base64.b64encode(signedData).decode(),
        "pub1": base64.b64encode(pubKey).decode(),
        "token": r["token"],
        "fingerPrint": FP,
        "nickName": NICK,
        "hrid": r["hrid"],
        "encPin": json.dumps(
            {
                "count": 1,
                "cipher": encrypt_pin(pin_key, OBFSCATED_PIN).hex(),
                "interval": 5,
            }
        )
        .replace(" ", "")
        .encode()
        .hex(),
        "encSeed": get_enc_seed(randData),
    }
    print(DATA)
    input()

    rk = s.post(
        "https://m.kbcard.com/CMN/API/MOBMCXOHMLGC0032?isAjax=Y&isNoFrame=Y&responseContentType=json&mainCC=b",
        data=DATA,
    )
    print(rk.json())
    print(s.cookies)
import re
from typing import Dict, List

import certifi
import ssl
import sys
import os


PROTO_TAG_ABRIDGED = b'\xef\xef\xef\xef'
PROTO_TAG_INTERMEDIATE = b'\xee\xee\xee\xee'
PROTO_TAG_SECURE = b'\xdd\xdd\xdd\xdd'

DC_DEFAULT_IPS: Dict[int, str] = {
    1: '149.154.175.50',
    2: '149.154.167.51',
    3: '149.154.175.100',
    4: '149.154.167.91',
    5: '149.154.171.5',
    203: '91.105.192.100'
}


def set_x25519(context: ssl.SSLContext) -> None:
    try:
        context.set_ecdh_curve('X25519')
    except Exception:
        pass


def create_ssl_context(*, check_hostname: bool = True) -> ssl.SSLContext:
    context = ssl.create_default_context()
    bundle_dir = getattr(sys, '_MEIPASS', None)
    try:
        cafile = (os.path.join(bundle_dir, 'certifi', 'cacert.pem')
                  if bundle_dir else certifi.where())
        context.load_verify_locations(cafile=cafile)
    except Exception:
        pass
    set_x25519(context)
    context.check_hostname = check_hostname
    return context

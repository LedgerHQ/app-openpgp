# SPDX-FileCopyrightText: 2026 Ledger SAS
# SPDX-License-Identifier: LicenseRef-LEDGER
"""
This module provides Ragger tests for private key import (Extended Header list)
"""

import pytest
from application_client.app_def import DataObject, Errors, PassWord
from application_client.command_sender import CommandSender
from Crypto.PublicKey import RSA
from ragger.backend import BackendInterface
from ragger.error import ExceptionRAPDU
from utils import (
    KEY_TEMPLATES,
    RSA_2048_FACTOR_LEN,
    RSA_E,
    TAG_EXTENDED_HEADER,
    TAG_TEMPLATE,
    check_pincode,
    extended_header,
    get_RSA_pub_key,
    put_data_chained,
    rsa_template,
    tl,
)


# In this test we import a valid RSA key
def test_import_rsa_key(backend: BackendInterface) -> None:
    client = CommandSender(backend)
    check_pincode(client, PassWord.PW3)
    client.set_template(DataObject.DO_SIG_ATTR, KEY_TEMPLATES["rsa2048"])

    key = RSA.generate(2048, e=int.from_bytes(RSA_E, "big"))
    p = key.p.to_bytes(RSA_2048_FACTOR_LEN, "big")
    q = key.q.to_bytes(RSA_2048_FACTOR_LEN, "big")
    template = rsa_template(len(p), len(q))
    key_data = RSA_E + p + q
    put_data_chained(client, DataObject.DO_EXTENDED_HEADER_LIST, extended_header(template, len(key_data), key_data))

    pubkey = get_RSA_pub_key(client, DataObject.DO_SIG_KEY)
    assert pubkey.n == key.n
    assert pubkey.e == key.e


# In this test we import RSA key data shorter than announced by its TLV lengths
def test_import_truncated_key_data(backend: BackendInterface) -> None:
    client = CommandSender(backend)
    check_pincode(client, PassWord.PW3)
    client.set_template(DataObject.DO_SIG_ATTR, KEY_TEMPLATES["rsa2048"])

    template = rsa_template(RSA_2048_FACTOR_LEN, RSA_2048_FACTOR_LEN)
    factors_len = 2 * RSA_2048_FACTOR_LEN
    partial = RSA_E + bytes(range(16))

    # Key data value longer than the received payload
    data = extended_header(template, len(RSA_E) + factors_len, partial)
    with pytest.raises(ExceptionRAPDU) as err:
        client.put_data(DataObject.DO_EXTENDED_HEADER_LIST, data)
    assert err.value.status == Errors.SW_WRONG_DATA

    # Component lengths exceeding the key data value
    data = extended_header(template, len(partial), partial)
    with pytest.raises(ExceptionRAPDU) as err:
        client.put_data(DataObject.DO_EXTENDED_HEADER_LIST, data)
    assert err.value.status == Errors.SW_WRONG_DATA


# In this test we import an Extended Header list cut inside its headers
def test_import_truncated_headers(backend: BackendInterface) -> None:
    client = CommandSender(backend)
    check_pincode(client, PassWord.PW3)
    client.set_template(DataObject.DO_SIG_ATTR, KEY_TEMPLATES["rsa2048"])

    template = rsa_template(RSA_2048_FACTOR_LEN, RSA_2048_FACTOR_LEN)
    data = extended_header(template, len(RSA_E), RSA_E)
    # Cut in the 4D, CRT and 7F48 headers, then in the 5F48 header
    template_start = len(tl(TAG_EXTENDED_HEADER, 0)) + len(tl(DataObject.DO_SIG_KEY, 0))
    key_data_start = template_start + len(tl(TAG_TEMPLATE, len(template))) + len(template)
    cuts = [*range(1, template_start + 3), key_data_start + 1, key_data_start + 2]
    for cut in cuts:
        with pytest.raises(ExceptionRAPDU) as err:
            client.put_data(DataObject.DO_EXTENDED_HEADER_LIST, data[:cut])
        assert err.value.status == Errors.SW_WRONG_LENGTH

    # The application is still running
    check_pincode(client, PassWord.PW3)

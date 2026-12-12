import hashlib
import ipaddress
import struct
from typing import Any, Dict, List, Optional, Tuple
CODE_ACCESS_REQUEST = 1
CODE_ACCESS_ACCEPT = 2
CODE_ACCESS_REJECT = 3
CODE_ACCOUNTING_REQUEST = 4
CODE_ACCOUNTING_RESPONSE = 5
CODE_NAMES = {1: 'Access-Request', 2: 'Access-Accept', 3: 'Access-Reject', 4: 'Accounting-Request', 5: 'Accounting-Response'}
ATTR_TYPES: Dict[str, int] = {'User-Name': 1, 'User-Password': 2, 'CHAP-Password': 3, 'NAS-IP-Address': 4, 'NAS-Port': 5, 'Service-Type': 6, 'Framed-Protocol': 7, 'Framed-IP-Address': 8, 'Framed-IP-Netmask': 9, 'Framed-Routing': 10, 'Filter-Id': 11, 'Framed-MTU': 12, 'Framed-Compression': 13, 'Login-IP-Host': 14, 'Login-Service': 15, 'Login-TCP-Port': 16, 'Reply-Message': 18, 'Callback-Number': 19, 'Callback-Id': 20, 'Framed-Route': 22, 'Framed-IPX-Network': 23, 'State': 24, 'Class': 25, 'Session-Timeout': 27, 'Idle-Timeout': 28, 'Calling-Station-Id': 31, 'Called-Station-Id': 30, 'NAS-Identifier': 32, 'Proxy-State': 33, 'Acct-Status-Type': 40, 'Acct-Input-Octets': 42, 'Acct-Output-Octets': 43, 'Acct-Session-Id': 44, 'Acct-Authentic': 45, 'Acct-Session-Time': 46, 'NAS-Port-Type': 61, 'Port-Limit': 62, 'NAS-Port-Id': 87, 'Message-Authenticator': 80}
ATTR_NAMES: Dict[int, str] = {v: k for k, v in ATTR_TYPES.items()}
SERVICE_TYPE_VALUES: Dict[str, int] = {'Login-User': 1, 'Framed-User': 2, 'Callback-Login-User': 3, 'Callback-Framed-User': 4, 'Outbound-User': 5, 'Administrative-User': 6, 'NAS-Prompt-User': 7, 'Authenticate-Only': 8, 'Outbound': 5, 'Framed': 2}
SERVICE_TYPE_NAMES: Dict[int, str] = {1: 'Login-User', 2: 'Framed-User', 3: 'Callback-Login-User', 4: 'Callback-Framed-User', 5: 'Outbound-User', 6: 'Administrative-User', 7: 'NAS-Prompt-User', 8: 'Authenticate-Only'}
FRAMED_PROTOCOL_VALUES: Dict[str, int] = {'PPP': 1, 'SLIP': 2, 'ARAP': 3, 'Gandalf': 4, 'Xylogics-IPX/SLIP': 5, 'X.75-Synchronous': 6}
FRAMED_PROTOCOL_NAMES: Dict[int, str] = {v: k for k, v in FRAMED_PROTOCOL_VALUES.items()}

def _decode_attribute_value(attr_type: int, raw_value: bytes) -> Any:
    IP_ATTRS = {4, 8, 9, 14, 23}
    INT_ATTRS = {5, 6, 7, 10, 12, 13, 15, 16, 27, 28, 40, 42, 43, 45, 46, 61, 62}
    STR_ATTRS = {1, 11, 18, 19, 20, 22, 25, 30, 31, 32, 33, 44, 87}
    if attr_type in IP_ATTRS and len(raw_value) == 4:
        return str(ipaddress.IPv4Address(raw_value))
    elif attr_type in INT_ATTRS and len(raw_value) == 4:
        return struct.unpack('!I', raw_value)[0]
    elif attr_type in STR_ATTRS:
        try:
            return raw_value.decode('utf-8')
        except UnicodeDecodeError:
            return raw_value.decode('latin-1')
    else:
        return raw_value.hex()

def _encode_attribute_value(attr_name: str, value: Any) -> bytes:
    IP_ATTRS = {'NAS-IP-Address', 'Framed-IP-Address', 'Framed-IP-Netmask', 'Login-IP-Host'}
    INT_ATTRS = {'NAS-Port', 'Service-Type', 'Framed-Protocol', 'Session-Timeout', 'Idle-Timeout', 'Framed-MTU', 'Framed-Routing', 'Framed-Compression', 'Login-Service', 'Login-TCP-Port', 'NAS-Port-Type', 'Port-Limit'}
    if attr_name in IP_ATTRS:
        return ipaddress.IPv4Address(str(value)).packed
    elif attr_name in INT_ATTRS:
        if isinstance(value, str):
            if attr_name == 'Service-Type':
                value = SERVICE_TYPE_VALUES.get(value, value)
            elif attr_name == 'Framed-Protocol':
                value = FRAMED_PROTOCOL_VALUES.get(value, value)
        return struct.pack('!I', int(value))
    else:
        if isinstance(value, bytes):
            return value
        return str(value).encode('utf-8')

def decode_radius_packet(data: bytes) -> Optional[Dict[str, Any]]:
    if len(data) < 20:
        return None
    code, identifier, length = struct.unpack('!BBH', data[:4])
    if length > len(data) or length < 20:
        return None
    authenticator = data[4:20]
    attributes: Dict[str, Any] = {}
    pos = 20
    raw_data = data[:length]
    while pos < len(raw_data):
        if pos + 2 > len(raw_data):
            break
        attr_type = raw_data[pos]
        attr_length = raw_data[pos + 1]
        if attr_length < 2 or pos + attr_length > len(raw_data):
            break
        attr_value_raw = raw_data[pos + 2:pos + attr_length]
        attr_name = ATTR_NAMES.get(attr_type, f'Unknown-{attr_type}')
        decoded_value = _decode_attribute_value(attr_type, attr_value_raw)
        if attr_name in attributes:
            if not isinstance(attributes[attr_name], list):
                attributes[attr_name] = [attributes[attr_name]]
            attributes[attr_name].append(decoded_value)
        else:
            attributes[attr_name] = decoded_value
        pos += attr_length
    return {'code': code, 'code_name': CODE_NAMES.get(code, f'Unknown-{code}'), 'identifier': identifier, 'length': length, 'authenticator': authenticator, 'attributes': attributes}

def encode_radius_reply(code: int, identifier: int, request_authenticator: bytes, secret: bytes, reply_attrs: Dict[str, Any]) -> bytes:
    encoded_attrs = b''
    for attr_name, attr_value in reply_attrs.items():
        attr_type = ATTR_TYPES.get(attr_name)
        if attr_type is None:
            continue
        try:
            raw_value = _encode_attribute_value(attr_name, attr_value)
        except Exception:
            continue
        attr_length = 2 + len(raw_value)
        if attr_length > 253:
            continue
        encoded_attrs += struct.pack('!BB', attr_type, attr_length) + raw_value
    total_length = 20 + len(encoded_attrs)
    header_temp = struct.pack('!BBH', code, identifier, total_length) + request_authenticator
    response_auth = hashlib.md5(header_temp + encoded_attrs + secret).digest()
    final_header = struct.pack('!BBH', code, identifier, total_length) + response_auth
    return final_header + encoded_attrs

def pretty_print_packet(packet: Dict[str, Any]) -> str:
    lines = [f"  Code      : {packet['code']} ({packet['code_name']})", f"  Identifier: {packet['identifier']}", f"  Length    : {packet['length']}", f"  Auth      : {packet['authenticator'].hex()}", f'  Attributes:']
    for k, v in packet['attributes'].items():
        lines.append(f'    {k:<30} = {v}')
    return '\n'.join(lines)

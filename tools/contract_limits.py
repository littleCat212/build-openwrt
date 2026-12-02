MAX_SETTINGS_BYTES=12*1024
MAX_BUILD_REQUEST_BYTES=16*1024
MAX_QUEUE_PAYLOAD_BYTES=24*1024

def utf8_bytes(value):
    return len(value.encode("utf-8"))

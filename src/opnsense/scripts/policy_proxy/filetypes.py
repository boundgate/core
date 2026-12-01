"""
    Copyright (c) 2026 Boundgate contributors
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
     this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.

    --------------------------------------------------------------------------------------
    File types of the File Filter profiles (catalogue filetypes.json), shared by both engines:
      - flow-based (scripts/policy_ips/filerules.py): the inspection engine identifies files with libmagic, the
        rules match the magic description (magic / magic_not of the catalogue)
      - proxy-based (filefilter.py, ICAP): sniff() identifies a file by its first bytes (signatures below,
        the same file formats the magic descriptions name), falls back to the name / content type for plain text
    Detection is by content: a renamed executable is still an executable; the name only decides for text files
    (scripts) and for formats whose signature lies beyond the first bytes (ISO images).
"""
import json
import os
import struct
import zlib

CATALOGUE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'filetypes.json')
_catalogue = None


def catalogue():
    global _catalogue
    if _catalogue is None:
        with open(CATALOGUE) as f_in:
            _catalogue = json.load(f_in)
    return _catalogue


def types():
    """ :return: type id => definition """
    return dict((t['id'], t) for t in catalogue().get('types', []))


def extension(name):
    name = (name or '').split('?', 1)[0].split('#', 1)[0].rstrip('/')
    base = name.rsplit('/', 1)[-1]
    return base.rsplit('.', 1)[-1].lower() if '.' in base else ''


OLE = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'
# CLSID of an MSI database (root storage), little endian
MSI_CLSID = bytes.fromhex('84100c0000000000c000000000000046')
ENCRYPTED_PACKAGE = 'EncryptedPackage'.encode('utf-16-le')


def _zip_kind(data):
    """ ZIP container: office document, Android / Java package or plain archive; encrypted first entry """
    encrypted = len(data) > 7 and bool(data[6] & 0x01)
    names = []
    offset = 0
    # local file headers within the bytes we have
    while offset + 30 <= len(data) and data[offset:offset + 4] == b'PK\x03\x04' and len(names) < 8:
        flags, = struct.unpack('<H', data[offset + 6:offset + 8])
        csize, = struct.unpack('<I', data[offset + 18:offset + 22])
        nlen, xlen = struct.unpack('<HH', data[offset + 26:offset + 30])
        names.append(data[offset + 30:offset + 30 + nlen].decode('latin-1', 'replace'))
        if flags & 0x08 or csize == 0xffffffff:
            break
        offset += 30 + nlen + xlen + csize
    text = ' '.join(names)
    if '[Content_Types].xml' in text or text.startswith(('word/', 'xl/', 'ppt/')):
        return 'msofficex', encrypted
    if 'AndroidManifest.xml' in text or 'classes.dex' in text:
        return 'apk', encrypted
    if 'META-INF/' in text or text.endswith('.class'):
        return 'jar', encrypted
    return 'zip', encrypted


def _pe_kind(data):
    if len(data) >= 0x40:
        pe, = struct.unpack('<I', data[0x3c:0x40])
        if pe + 24 <= len(data) and data[pe:pe + 4] == b'PE\x00\x00':
            characteristics, = struct.unpack('<H', data[pe + 22:pe + 24])
            return 'dll' if characteristics & 0x2000 else 'exe'
    return 'exe'


def sniff_bytes(data):
    """ :return: (type id or None, encrypted) from the first bytes of a file """
    if data[:2] == b'MZ':
        return _pe_kind(data), False
    if data[:4] == b'\x7fELF':
        return 'elf', False
    if data[:4] in (b'\xfe\xed\xfa\xce', b'\xfe\xed\xfa\xcf', b'\xce\xfa\xed\xfe', b'\xcf\xfa\xed\xfe'):
        return 'macho', False
    if data[:4] == b'\xca\xfe\xba\xbe' and len(data) >= 8:
        # universal Mach-O binary (few architectures) or a Java class file (version numbers)
        count, = struct.unpack('>I', data[4:8])
        return ('macho' if count < 20 else 'jar'), False
    if data[:8] == OLE:
        if MSI_CLSID in data:
            return 'msi', False
        return 'msoffice', ENCRYPTED_PACKAGE in data
    if data[:4] == b'PK\x03\x04' or data[:4] == b'PK\x05\x06':
        return _zip_kind(data)
    if b'%PDF-' in data[:1024]:
        return 'pdf', b'/Encrypt' in data
    if data[:6] == b'Rar!\x1a\x07':
        return 'rar', False
    if data[:6] == b'7z\xbc\xaf\x27\x1c':
        return '7z', False
    if data[:2] == b'\x1f\x8b' or data[:3] == b'BZh' or data[:6] == b'\xfd7zXZ\x00':
        return 'gzip', False
    if data[257:262] == b'ustar':
        return 'tar', False
    if data[:4] == b'MSCF':
        return 'cab', False
    if data[:4] == b'dex\n':
        return 'apk', False
    if len(data) > 0x8006 and data[0x8001:0x8006] == b'CD001':
        return 'iso', False
    if data[:2] == b'#!':
        return 'script', False
    return None, False


def sniff(data, name='', mime=''):
    """
    :param data: first bytes of the (decoded) file
    :param name: file name or URL path
    :param mime: content type of the transfer
    :return: (type id or None, encrypted, how: magic | name)
    """
    kind, encrypted = sniff_bytes(data)
    if kind is not None:
        return kind, encrypted, 'magic'
    ext = extension(name)
    mime = (mime or '').split(';', 1)[0].strip().lower()
    for tid, definition in types().items():
        # by name only for plain text files and formats identified beyond the first bytes
        if tid in ('script', 'iso') and (ext in definition.get('ext', []) or mime in definition.get('mime', [])):
            return tid, False, 'name'
    return None, False, ''


_brotli = None
BROTLI_LIBS = ('libbrotlidec.so.1', '/usr/local/lib/libbrotlidec.so.1', 'libbrotlidec.so')


def _brotli_decoder():
    """ :return: callable(data, limit) -> first decoded bytes of a (possibly truncated) brotli stream, None when
        neither the python module nor the library (package brotli) is available """
    global _brotli
    if _brotli is not None:
        return _brotli or None
    _brotli = False
    try:
        import brotli

        def module_decode(data, limit):
            return brotli.Decompressor().process(data)[:limit]
        _brotli = module_decode
        return _brotli
    except ImportError:
        pass
    import ctypes
    for name in BROTLI_LIBS:
        try:
            lib = ctypes.CDLL(name)
        except OSError:
            continue
        lib.BrotliDecoderCreateInstance.restype = ctypes.c_void_p
        lib.BrotliDecoderCreateInstance.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        lib.BrotliDecoderDestroyInstance.argtypes = [ctypes.c_void_p]
        lib.BrotliDecoderDecompressStream.restype = ctypes.c_int
        lib.BrotliDecoderDecompressStream.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]

        def lib_decode(data, limit, lib=lib):
            state = lib.BrotliDecoderCreateInstance(None, None, None)
            if not state:
                return b''
            try:
                src = ctypes.create_string_buffer(bytes(data), len(data))
                dst = ctypes.create_string_buffer(limit)
                avail_in = ctypes.c_size_t(len(data))
                next_in = ctypes.c_void_p(ctypes.addressof(src))
                avail_out = ctypes.c_size_t(limit)
                next_out = ctypes.c_void_p(ctypes.addressof(dst))
                # 0 error, 1 done, 2 needs more input (truncated preview), 3 output full: what was decoded counts
                lib.BrotliDecoderDecompressStream(state, ctypes.byref(avail_in), ctypes.byref(next_in),
                                                  ctypes.byref(avail_out), ctypes.byref(next_out), None)
                return dst.raw[:limit - avail_out.value]
            finally:
                lib.BrotliDecoderDestroyInstance(state)
        _brotli = lib_decode
        return _brotli
    return None


def decodable_encodings():
    """ content encodings decode() can read (the proxy asks servers for these only, see ProxyConfig) """
    return ['gzip', 'x-gzip', 'deflate'] + (['br'] if _brotli_decoder() is not None else [])


def decode(data, encoding):
    """ first bytes of a body with a content encoding (gzip / deflate / br), as far as they decompress """
    encoding = (encoding or '').strip().lower()
    if encoding in ('', 'identity'):
        return data
    try:
        if encoding in ('gzip', 'x-gzip'):
            return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data, 65536)
        if encoding == 'deflate':
            try:
                return zlib.decompressobj().decompress(data, 65536)
            except zlib.error:
                return zlib.decompressobj(-zlib.MAX_WBITS).decompress(data, 65536)
    except zlib.error:
        return b''
    if encoding == 'br':
        decoder = _brotli_decoder()
        if decoder is not None:
            try:
                return decoder(data, 65536)
            except Exception:
                return b''
    # others (zstd, ...): the content can not be sniffed
    return None


PAGE = """<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style type="text/css">
html, body {{ margin: 0; padding: 0; background: #eef1f4; color: #2d3742; font-family: -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; font-size: 15px; }}
.bar {{ background: #2f3b47; color: #fff; padding: 14px 28px; font-size: 14px; letter-spacing: .02em; }}
.bar b {{ color: #fff; font-weight: 600; }}
.card {{ max-width: 720px; margin: 48px auto; background: #fff; border-radius: 6px; box-shadow: 0 1px 3px rgba(0,0,0,.12); overflow: hidden; }}
.head {{ border-left: 6px solid #C03E14; padding: 22px 28px 14px; }}
.head h1 {{ margin: 0 0 6px; font-size: 22px; font-weight: 600; color: #C03E14; }}
.head p {{ margin: 0; color: #4b5866; line-height: 1.5; }}
.row {{ display: flex; border-top: 1px solid #e3e7eb; font-size: 14px; }}
.k {{ flex: 0 0 150px; padding: 9px 0 9px 28px; color: #6b7785; }}
.v {{ flex: 1 1 auto; padding: 9px 28px 9px 0; word-break: break-all; }}
.foot {{ padding: 14px 28px 20px; color: #6b7785; font-size: 13px; border-top: 1px solid #e3e7eb; }}
</style>
</head><body>
<div class="bar"><b>{host}</b> &middot; {section}</div>
<div class="card">
<div class="head">
<h1>{title}</h1>
<p>{text}</p>
</div>
<div class="rows">
{rows}
</div>
<div class="foot">If you think this file should not be blocked, contact your network administrator and mention the details above.</div>
</div>
</body></html>
"""


def block_page(host, section, title, text, rows):
    """ block page of the AntiVirus / File Filter (UTF-8 bytes), rows: list of (label, value), values are escaped """
    import html
    body = PAGE.format(
        host=html.escape(host), section=html.escape(section), title=html.escape(title), text=html.escape(text),
        rows='\n'.join('<div class="row"><div class="k">%s</div><div class="v">%s</div></div>' % (
            html.escape(k), html.escape(str(v))) for k, v in rows if v not in (None, ''))
    )
    return body.encode('utf-8')

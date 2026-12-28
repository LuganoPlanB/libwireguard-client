#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Audit the application sources and their actual compiled call sites."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

NETWORK = {'socket', 'bind', 'connect', 'send', 'recvmsg'}
AUTONOMOUS = {'socketpair', 'listen', 'accept', 'accept4', 'sendto', 'recvfrom', 'sendmsg', 'sendmmsg', 'recvmmsg', 'recv',
              'getaddrinfo', 'gethostbyname', 'gethostbyname2', 'getnameinfo', 'res_query', 'res_search',
              'system', 'popen', 'execve', 'execv', 'execvp', 'execl', 'execlp', 'fork', 'vfork',
              'posix_spawn', 'posix_spawnp', 'dlopen', 'curl_easy_perform'}
TLS_NETWORK = {'BIO_new_connect', 'BIO_new_ssl_connect', 'BIO_new_socket', 'BIO_new_accept', 'BIO_s_connect',
               'BIO_s_socket', 'BIO_s_accept', 'SSL_set_fd', 'SSL_set_rfd', 'SSL_set_wfd',
               'OSSL_HTTP_get', 'OSSL_HTTP_open', 'SSL_CTX_set_default_verify_paths', 'SSL_CTX_set_cert_verify_callback'}
AUTONOMOUS |= TLS_NETWORK


def imported(nm, binary):
    result = subprocess.run([nm, '-u', str(binary)], text=True, capture_output=True, check=True)
    return {line.split()[-1].split('@')[0] for line in result.stdout.splitlines() if line.strip()}


def final_audit(binary, nm, objdump, evidence):
    symbols = imported(nm, binary)
    disassembly = subprocess.check_output([objdump, '-dC', '--no-show-raw-insn', str(binary)], text=True)
    definitions = set(re.findall(r'^[0-9a-f]+ <([^<>]+)>:$', disassembly, re.M))
    sanitizer = '__asan_init' in symbols or '__asan_init' in definitions
    path = evidence / (binary.name + '-' + hashlib.sha256(binary.read_bytes()).hexdigest()[:16] + '.disassembly')
    path.write_text(disassembly)
    failures, calls = [], []
    for symbol in sorted(symbols & AUTONOMOUS):
        failures.append('autonomous final import: ' + symbol)
    function = ''
    for line in disassembly.splitlines():
        match = re.match(r'^[0-9a-f]+ <(.*)>:$', line)
        if match:
            function = match.group(1)
        if (not re.search(r'\b(?:callq?|jmpq?)\b', line) or function.endswith('@plt') or
                (sanitizer and function.startswith('__interceptor_trampoline_'))):
            continue
        target = re.search(r'<([^<>]+)>', line)
        if not target:
            continue
        symbol = target.group(1).split('@')[0]
        interceptor = re.fullmatch(r'_{2,3}interceptor_(?:trampoline_)?(.+)', symbol)
        if sanitizer and interceptor:
            symbol = interceptor.group(1)
        if symbol in AUTONOMOUS:
            failures.append('autonomous final call: ' + function + ' -> ' + symbol)
        if symbol not in NETWORK:
            continue
        expected = {'socket': 'open', 'bind': 'open', 'connect': 'open', 'send': 'send', 'recvmsg': 'receive'}[symbol]
        valid = function.startswith('wgc::platform::Udp::' + expected + '(')
        calls.append({'caller': function, 'target': symbol, 'instruction': line.strip(), 'allowed': valid})
        if not valid:
            failures.append('unattributed final network call: ' + function + ' -> ' + symbol)
    found = {call['target'] for call in calls}
    if not NETWORK <= found or (not sanitizer and not NETWORK <= symbols):
        failures.append('missing final outer UDP imports/call sites')
    return {'binary': str(binary), 'sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
            'sanitizer': sanitizer,
            'calls': calls, 'failures': failures,
            'disassembly': {'path': str(path), 'bytes': path.stat().st_size,
                            'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--objects', type=Path, required=True)
    p.add_argument('--nm', required=True)
    p.add_argument('--objdump', required=True)
    p.add_argument('--cpp', type=Path, required=True)
    p.add_argument('--c', type=Path, required=True)
    p.add_argument('--negative', type=Path, required=True)
    p.add_argument('--tls', type=Path)
    p.add_argument('--tls-negative', type=Path)
    p.add_argument('--evidence-directory', type=Path, required=True)
    args = p.parse_args()
    forbidden = re.compile(r'\b(socket|connect|send|recv|sendto|recvfrom|sendmsg|recvmsg|shutdown|close|getaddrinfo|gethostbyname|gethostbyname2|getnameinfo|res_query|res_search|system|popen|execve|posix_spawn|dlopen|curl_easy_perform)\s*\(')
    failures = []
    sources = sorted(path for path in args.source.iterdir() if path.suffix in ('.h', '.hpp', '.c', '.cpp'))
    for path in sources:
        text = path.read_text()
        text = re.sub(r'/\*.*?\*/|//[^\n]*', '', text, flags=re.S)
        # Network::connect is an application method; a bare or ::connect is not.
        text = text.replace('Network::connect(', 'application_method(').replace('network.connect(', 'application_method(')
        text = text.replace('wgc_error connect(', 'wgc_error application_method(')
        text = text.replace('= connect(', '= application_method(')
        text = re.sub(r'\bwgc_[a-z_]+\s*\(', 'public_api(', text)
        if forbidden.search(text):
            failures.append(str(path) + ': direct networking/process call')
        if re.search(r'\b(?:' + '|'.join(sorted(TLS_NETWORK)) + r'|SSL_VERIFY_NONE)\b', text):
            failures.append(str(path) + ': autonomous TLS I/O or verification bypass')
        if re.search(r'#\s*include\s*[<"](?:sys/|arpa/|netinet/|netdb|resolv|curl)', text):
            failures.append(str(path) + ': autonomous network header')
        tls_headers = re.findall(r'#\s*include\s*<openssl/([^>]+)>', text)
        if tls_headers and (path.name != 'tls.cpp' or tls_headers != ['ssl.h', 'x509v3.h', 'err.h']):
            failures.append(str(path) + ': unexpected TLS include boundary')
    c17 = (args.source / 'c17.c').read_text()
    includes = re.findall(r'#\s*include\s*([^\n]+)', c17)
    if includes != ['"wireguard_client.h"', '<ctype.h>', '<stdio.h>', '<string.h>']:
        failures.append('C17 client must include only the public C header and standard C headers')
    objects = sorted(args.objects.rglob('*.o'))
    required = {'network.cpp.o', 'main.cpp.o', 'c17.c.o'}
    if args.tls:
        required.add('tls.cpp.o')
    if {path.name for path in objects} != required:
        failures.append('missing/unexpected application objects')
    symbols = set()
    for obj in objects:
        result = subprocess.run([args.nm, '-u', str(obj)], text=True, capture_output=True, check=True)
        symbols.update(line.split()[-1].split('@')[0] for line in result.stdout.splitlines() if line.strip())
    forbidden_symbols = NETWORK | AUTONOMOUS | {'shutdown', 'close', 'dlsym'}
    if symbols & forbidden_symbols:
        failures.append('forbidden application imports: ' + ','.join(sorted(symbols & forbidden_symbols)))
    expected_api = {'wgc_open', 'wgc_close', 'wgc_cancel', 'wgc_release', 'wgc_dial_hostname', 'wgc_write', 'wgc_read',
                    'wgc_shutdown_write', 'wgc_stream_cancel', 'wgc_stream_release', 'wgc_udp_open', 'wgc_udp_send',
                    'wgc_udp_recv', 'wgc_udp_cancel', 'wgc_udp_release'}
    if not expected_api <= symbols:
        failures.append('missing expected public transport calls')
    if args.tls and not {'BIO_new', 'BIO_s_mem', 'SSL_set_bio', 'SSL_set1_host', 'SSL_get_verify_result', 'SSL_do_handshake', 'SSL_read_ex', 'SSL_write_ex'} <= symbols:
        failures.append('missing memory-BIO/verified TLS calls')
    args.evidence_directory.mkdir(parents=True, exist_ok=True)
    binaries = [args.cpp, args.c] + ([args.tls] if args.tls else [])
    final = [final_audit(path, args.nm, args.objdump, args.evidence_directory) for path in binaries]
    for result in final:
        failures.extend(result['binary'] + ': ' + failure for failure in result['failures'])
    negative = final_audit(args.negative, args.nm, args.objdump, args.evidence_directory)
    process_detected = ('autonomous final import: system' in negative['failures'] or
                        'autonomous final call: main -> system' in negative['failures'])
    if (not process_detected or
            not any('unattributed final network call: main -> socket' in failure for failure in negative['failures'])):
        failures.append('negative control did not detect both a direct socket caller and autonomous process import')
    tls_negative = None
    if args.tls:
        if not args.tls_negative:
            failures.append('TLS negative control required')
        else:
            tls_negative = final_audit(args.tls_negative, args.nm, args.objdump, args.evidence_directory)
            if 'autonomous final import: BIO_new_connect' not in tls_negative['failures']:
                failures.append('TLS negative control did not detect network BIO constructor')
    record = {'final': final, 'negative': negative, 'tlsNegative': tls_negative, 'failures': failures,
              'auditScriptSha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'sources': [{'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()} for path in sources],
              'objects': [{'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()} for path in objects]}
    payload = json.dumps(record, indent=2) + '\n'
    report = args.evidence_directory / ('audit-' + hashlib.sha256(payload.encode()).hexdigest() + '.json')
    if report.exists():
        if report.read_text() != payload:
            raise RuntimeError('versioned audit evidence collision')
    else:
        report.write_text(payload)
    if failures:
        print('\n'.join(failures))
        return 1
    print(f'PASS application audit sources={len(sources)} objects={len(objects)} executables={len(final)} attributed_outer_calls={sum(len(r["calls"]) for r in final)} negative_control=detected C17_public_only=1')
    print(json.dumps({'manifest': str(report), 'sha256': hashlib.sha256(report.read_bytes()).hexdigest()}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

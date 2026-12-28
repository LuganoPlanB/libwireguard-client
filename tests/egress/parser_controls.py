#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Raw syscall-text controls for fail-closed protected observation parsing."""
import json
from evidence import trace


def main():
    socket = '7 100.000001 socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) = 3\n'
    connect = '7 100.000002 connect(3, {sa_family=AF_INET, sin_port=htons(40001), sin_addr=inet_addr("127.0.0.1")}, 16) = 0\n'
    rejected = [
        '7 100.000001 socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)) = -1 EPERM (Operation not permitted)\n',
        '7 100.000001 socket(AF_NETLINK, SOCK_DGRAM, NETLINK_ROUTE) = -1 EPERM (Operation not permitted)\n',
        '7 100.000001 socket(0x1234, SOCK_DGRAM, 0) = -1 EAFNOSUPPORT (Address family not supported)\n',
        '7 100.000001 socket(AF_INET, SOCK_RAW, IPPROTO_RAW) = -1 EPERM (Operation not permitted)\n',
        '7 100.000001 socketpair(AF_UNIX, SOCK_STREAM, 0, [3, 4]) = 0\n',
        '7 100.000002 sendto(88, "plaintext", 9, 0, NULL, 0) = -1 EBADF (Bad file descriptor)\n',
        '7 100.000002 write(88, "plaintext", 9) = -1 EBADF (Bad file descriptor)\n',
        connect,
        socket + '7 100.000002 connect(3, {sa_family=AF_UNSPEC}, 16) = -1 EINVAL (Invalid argument)\n',
        socket + '7 100.000002 connect(3, {sa_family=AF_INET, sin_port=htons(4)}, 16) = -1 EINVAL (Invalid argument)\n',
        socket + connect + '7 100.000003 sendto(3, "plaintext", 9, 0, {sa_family=AF_PACKET, sll_protocol=htons(ETH_P_ALL)}, 20) = -1 EPERM (Operation not permitted)\n',
        socket + connect + '7 100.000003 sendto(3, "plaintext", 9, 0, {sa_family=AF_INET, sin_port=htons(9)}, 16) = -1 EINVAL (Invalid argument)\n',
        socket + connect + '7 100.000003 sendto(3, "plaintext", 9, 0, 0x12345678, 16) = -1 EFAULT (Bad address)\n',
        socket + connect + '7 100.000003 sendmsg(3, {msg_name=0x12345678, msg_namelen=16}, 0) = -1 EFAULT (Bad address)\n',
    ]
    for number, text in enumerate(rejected):
        try:
            trace(text, [], shared=True, strict=True)
        except ValueError:
            pass
        else:
            raise ValueError('Unexplained raw syscall accepted: ' + str(number))
    trace(socket.replace('IPPROTO_UDP', 'IPPROTO_IP'), [], shared=True, strict=True)
    repeated = trace(socket + connect + connect, [], shared=True, strict=True)
    if len([row for row in repeated['events'] if row['op'] == 'connect']) != 2:
        raise ValueError('Repeated connect attempt lost')
    failed = trace(socket + connect + '7 100.000003 sendto(3, "plaintext", 9, 0, NULL, 0) = -1 EPERM (Operation not permitted)\n', [], shared=True, strict=True)
    send = failed['events'][-1]
    if send['result'] != -1 or send['frames'] or len(send['payloads']) != 1:
        raise ValueError('Failed plaintext send attempt lost')
    trace('7 100.000001 openat(AT_FDCWD, "/proc/7/task/7/comm", O_WRONLY) = 4</proc/7/task/7/comm>\n7 100.000002 write(4</proc/7/task/7/comm>, "worker", 6) = 6\n', [], shared=True, strict=True)
    trace('7 100.000001 eventfd2(0, EFD_CLOEXEC|EFD_NONBLOCK) = 4<anon_inode:[eventfd]>\n7 100.000002 write(4<anon_inode:[eventfd]>, "\\1\\0\\0\\0\\0\\0\\0\\0", 8) = 8\n', [], shared=True, strict=True)
    trace('7 100.000001 write(1, "result=0\\n", 9) = 9\n', [], shared=True, strict=True)
    trace('7 100.000001 eventfd2(0, EFD_CLOEXEC|EFD_NONBLOCK) = 3<anon_inode:[eventfd]>\n7 100.000002 close(3<anon_inode:[eventfd]> <unfinished ...>\n8 100.000003 eventfd2(0, EFD_CLOEXEC|EFD_NONBLOCK) = 3<anon_inode:[eventfd]>\n7 100.000004 <... close resumed>) = 0\n8 100.000005 write(3<anon_inode:[eventfd]>, "\\1\\0\\0\\0\\0\\0\\0\\0", 8) = 8\n', [], shared=True, strict=True)
    resumed = trace(socket + connect + '7 100.000003 sendto(3, "plaintext", 9, 0, NULL, 0 <unfinished ...>\n7 100.000004 <... sendto resumed>) = -1 EPERM (Operation not permitted)\n', [], shared=True, strict=True)
    if resumed['events'][-1]['timestamp'] != 100.000003 or resumed['events'][-1]['completedTimestamp'] != 100.000004:
        raise ValueError('Resumed operation lost causal timestamps')
    frame = r'"\x02' + r'\x00' * 91 + '"'
    received = trace(socket + connect + '7 100.000003 recvmsg(3, {msg_name={sa_family=AF_INET, sin_port=htons(40001), sin_addr=inet_addr("127.0.0.1")}, msg_iov=[{iov_base=' + frame + ', iov_len=92}], msg_iovlen=1}, 0) = 92\n', [], shared=True, strict=True)
    if len(received['events'][-1]['payloads']) != 1 or received['events'][-1]['frames'][0]['bytes'] != 92:
        raise ValueError('Sockaddr text confused with receive data')
    annotated = trace(socket + connect + '7 100.000003 sendto(3<UDP:[127.0.0.1:12345->127.0.0.1:40001]>, ' + frame + ', 92, MSG_NOSIGNAL, NULL, 0) = 92\n', [], shared=True, strict=True)
    if len(annotated['events'][-1]['frames']) != 1:
        raise ValueError('Connected FD annotation obscured data buffer')
    print(json.dumps({'executed': len(rejected) + 10, 'passed': len(rejected) + 10, 'failed': 0, 'skipped': 0}))


if __name__ == '__main__':
    main()

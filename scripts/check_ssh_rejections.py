"""Requests that russh rejects before calling Relay's server handler."""
import socket
import sys

from paramiko import ChannelException, Message, Transport
from paramiko.common import MSG_CHANNEL_OPEN


class Client(Transport):
    def _parse_channel_open_failure(self, data):
        # russh can also send a generic denial when the response handle
        # drops. Paramiko stores only the last exception across all channels.
        msg = Message(data.get_remainder())
        self.denials.setdefault(msg.get_int(), msg.get_int())
        super()._parse_channel_open_failure(data)

    def _send_user_message(self, data):
        # Paramiko handles the common channel header. Supply the two extra
        # strings required by OpenSSH's forwarded-streamlocal extension.
        msg = Message(data.asbytes())
        if msg.get_byte() == bytes([MSG_CHANNEL_OPEN]) and msg.get_text() == 'forwarded-streamlocal@openssh.com':
            data.add_string('/unused.sock')
            data.add_string('')
        super()._send_user_message(data)


def main():
    with socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=5) as stream, Client(stream) as client:
        client.denials = {}
        client.start_client(timeout=5)
        client.auth_password('alice', sys.stdin.readline().strip())
        assert client.is_authenticated()
        for channel, (name, reason) in enumerate([('unknown@relay.test', 3), ('auth-agent@openssh.com', 1),
                                                  ('forwarded-streamlocal@openssh.com', 1)]):
            try:
                client.open_channel(name, timeout=5)
            except ChannelException:
                assert client.denials[channel] == reason, (name, client.denials)
            else:
                raise AssertionError(f'{name} unexpectedly accepted')
        assert client.global_request('unknown@relay.test', wait=True) is None
        assert client.is_active() and client.is_authenticated()


if __name__ == '__main__':
    main()

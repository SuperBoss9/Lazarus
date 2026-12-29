# Networks

Русский: [../NETWORKS.md](../NETWORKS.md).

A subnet uses CIDR, for example `192.168.1.0/24`. Empty values are allowed.
Locality and route fields are stored only; Lazarus does not currently use them
to choose a route or send Wake-on-LAN.

The indicator next to a network shows whether its router answers. The address
is chosen in this order:

1. the address and port of a Keenetic / Netcraze wake method (TCP);
2. the first address of an IPv4 subnet, such as `192.168.1.1` for `192.168.1.0/24` (ping);
3. for an IPv6 network, the address and port of a remote wake method (TCP).

It is checked together with the automatic computer checks and sends no
password. When no address is known, the indicator stays grey.

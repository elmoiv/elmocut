class Device:
    def __init__(self, **kwargs):
        self.ip = kwargs['ip']
        self.ipv6 = kwargs.get('ipv6', '-')
        self.mac = kwargs['mac']
        self.vendor = kwargs['vendor']
        self.type = kwargs['dtype']
        self.hostname = kwargs.get('hostname', '-')
        self.name = kwargs['name']
        self.admin = kwargs['admin']
        self.ipv6_addrs = list(kwargs.get('ipv6_addrs', []))

    def __str__(self):
        return (
            f"Device(name={self.name}, hostname={self.hostname}, "
            f"ip={self.ip}, ipv6={self.ipv6}, mac={self.mac})"
        )

    def __repr__(self):
        return self.__str__()

    def to_dict(self):
        data = self.__dict__.copy()
        data.pop('ipv6_addrs', None)
        return data

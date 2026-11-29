"""Read recorded Nmap observations without opening network connections."""
from ipaddress import ip_address
from xml.etree import ElementTree

MAX_XML_BYTES = 16 * 1024 * 1024


def observation_rank(observation):
    return observation['state'] == 'open', observation['method'] == 'probed'


def load_inventory(path):
    inventory = {'schema_version': 1, 'source': path.name, 'status': 'MISSING', 'assets': []}
    try:
        with path.open('rb') as source:
            data = source.read(MAX_XML_BYTES + 1)
        if len(data) > MAX_XML_BYTES:
            raise ValueError('XML exceeds the 16 MiB import limit')
        document = data.decode('utf-8-sig')
        if '<!ENTITY' in document:
            raise ValueError('XML entity declarations are unsupported')
        root = ElementTree.fromstring(document)
        if root.tag != 'nmaprun' or root.get('scanner') != 'nmap':
            raise ValueError('Expected an Nmap XML document')
    except FileNotFoundError:
        return inventory
    except (OSError, ValueError, ElementTree.ParseError) as exc:
        inventory.update(status='INVALID', detail=str(exc))
        return inventory

    finished = root.find('runstats/finished')
    inventory['status'] = 'IMPORTED' if finished is not None and finished.get('exit') == 'success' else 'PARTIAL'
    inventory['scanner_version'] = root.get('version')
    assets = {}
    services = {}
    for host in root.findall('host'):
        # Nmap lists the scanned network address before link-layer addresses.
        node = host.find("address[@addrtype='ipv4']")
        if node is None:
            node = host.find("address[@addrtype='ipv6']")
        if node is None:
            continue
        try:
            address = ip_address(node.get('addr', ''))
        except ValueError:
            continue
        key = str(address)
        asset = assets.setdefault(key, {
            'id': 'ip:' + key, 'address': key, 'ip_version': address.version,
            'hostnames': [], 'services': [],
        })
        asset['hostnames'].extend(name.get('name') for name in host.findall('hostnames/hostname') if name.get('name'))
        for port in host.findall('ports/port'):
            protocol = port.get('protocol')
            state = port.find('state')
            try:
                number = int(port.get('portid', ''))
            except ValueError:
                continue
            if protocol not in {'tcp', 'udp', 'sctp'} or not 0 <= number <= 65535:
                continue
            if state is None or state.get('state') not in {'open', 'open|filtered'}:
                continue
            service = port.find('service')
            attributes = service.attrib if service is not None else {}
            observation = {
                'protocol': protocol, 'port': number, 'state': state.get('state'),
                'name': attributes.get('name'), 'method': attributes.get('method'),
                'tunnel': attributes.get('tunnel'), 'product': attributes.get('product'),
                'version': attributes.get('version'),
                'script_ids': sorted({s.get('id') for s in port.findall('script') if s.get('id')}),
            }
            identity = (key, protocol, number)
            prior = services.get(identity)
            if prior is not None:
                observation['script_ids'] = sorted(set(observation['script_ids'] + prior['script_ids']))
                if observation_rank(prior) >= observation_rank(observation):
                    prior['script_ids'] = observation['script_ids']
                    continue
            services[identity] = observation
    for (key, _, _), service in sorted(services.items()):
        assets[key]['services'].append(service)
    for key in sorted(assets):
        asset = assets[key]
        asset['hostnames'] = sorted(set(asset['hostnames']))
        inventory['assets'].append(asset)
    return inventory


def inventory_rows(inventory):
    """Yield display rows, including assets with no reported ports."""
    for asset in inventory['assets']:
        names = ', '.join(asset['hostnames'])
        if not asset['services']:
            yield asset['address'], names, '', '', ''
        for service in asset['services']:
            yield (
                asset['address'], names, f"{service['port']}/{service['protocol']}",
                service['state'], service['name'] or '',
            )

import io
import json
from pathlib import Path
import unittest
import tempfile

import app as website
from challenge_grader import parse_topology, decrypt_pkt_bytes, _check_router_gateway, _check_pc_network, _check_subinterface
from lab_analyzer import analyze_lab, read_lab, validate_rules
from pkt_generator import _encode_pkt


def lab_xml(gateway='192.168.1.1'):
    return f'''<PACKETTRACER5><NETWORK><DEVICES>
    <DEVICE><ENGINE><TYPE model="1941">Router</TYPE><NAME>R1</NAME><RUNNINGCONFIG>
    <LINE>interface GigabitEthernet0/0</LINE><LINE>ip address 192.168.1.1 255.255.255.0</LINE><LINE>no shutdown</LINE><LINE>!</LINE>
    </RUNNINGCONFIG><STARTUPCONFIG><LINE>interface GigabitEthernet0/0</LINE><LINE>ip address 192.168.2.1 255.255.255.0</LINE></STARTUPCONFIG></ENGINE></DEVICE>
    <DEVICE><ENGINE><TYPE model="Laptop-PT">Laptop</TYPE><NAME>PC0</NAME><PORT><TYPE>eCopperGigabitEthernet</TYPE><IP>192.168.1.10</IP><SUBNET>255.255.255.0</SUBNET><PORT_GATEWAY>{gateway}</PORT_GATEWAY><PORT_DHCP_ENABLE>false</PORT_DHCP_ENABLE></PORT></ENGINE></DEVICE>
    </DEVICES></NETWORK></PACKETTRACER5>'''.encode()


class LabAnalyzerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.good = _encode_pkt(lab_xml())
        cls.bad = _encode_pkt(lab_xml('10.0.0.1'))

    def test_running_config_preferred_and_gigabit_laptop_parsed(self):
        lab = read_lab(self.good)
        self.assertEqual(lab[0]['interfaces'][0]['ip'], '192.168.1.1')
        self.assertEqual(lab[1]['kind'], 'endpoint')
        self.assertEqual(lab[1]['networks'][0]['ip'], '192.168.1.10')

    def test_weighted_rubric_score_and_reference_comparison(self):
        rubric = [
            {'type':'interface_ipv4','device':'R1','interface':'GigabitEthernet0/0','ip':'192.168.1.1','mask':'255.255.255.0','points':20},
            {'type':'endpoint_ipv4','device':'PC0','ip':'192.168.1.10','mask':'255.255.255.0','gateway':'192.168.1.1','points':20},
            {'type':'vlans','device':'SW1','vlans':[10],'points':10},
        ]
        self.assertEqual(analyze_lab(self.good, rubric=rubric)['score']['percent'], 80)
        self.assertEqual(analyze_lab(self.good, reference=self.good)['score']['percent'], 100)
        self.assertLess(analyze_lab(self.bad, reference=self.good)['score']['percent'], 100)
        self.assertEqual(analyze_lab(self.bad)['score']['failed'], 1)

    def test_no_measurements_never_produce_perfect_score(self):
        xml = b'<PACKETTRACER5><NETWORK><DEVICES><DEVICE><ENGINE><TYPE model="Sensor">IoT</TYPE><NAME>Sensor0</NAME></ENGINE></DEVICE></DEVICES></NETWORK></PACKETTRACER5>'
        result = analyze_lab(_encode_pkt(xml))
        self.assertIsNone(result['score']['percent'])
        self.assertEqual(result['coverage']['recognized_devices'], 0)
        with self.assertRaises(ValueError):
            analyze_lab(_encode_pkt(b'<PACKETTRACER5><NETWORK><DEVICES/></NETWORK></PACKETTRACER5>'))

    def test_local_packet_tracer_template(self):
        template = Path('templates/packet_tracer/base_lab.pkt')
        if not template.is_file():
            self.skipTest('A local Packet Tracer template is required')
        real = template.read_bytes()
        self.assertGreater(len(read_lab(real)), 0)
        self.assertEqual(parse_topology(decrypt_pkt_bytes(real))['pcs'][0]['model'], 'PC-PT')

    def test_xml_and_rubric_rejections(self):
        with self.assertRaises(ValueError):
            parse_topology(b'<!DOCTYPE foo [<!ENTITY a "test">]><foo/>')
        with self.assertRaises(ValueError):
            parse_topology(b'<invalid/>')
        with self.assertRaises(ValueError):
            validate_rules([{'type':'device','device':'R1','points':float('nan')}])

    def test_upload_modes_and_bad_inputs(self):
        website.app.config['TESTING'] = True
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        website.app.config['WORKSPACE_DATABASE'] = str(Path(temp.name)/'workspace.sqlite3')
        client = website.app.test_client()
        client.get('/')
        with client.session_transaction() as state:
            token = state['csrf_token']
        def upload(data, **extra):
            return client.post('/api/labs/analyze',headers={'X-CSRF-Token':token},data={'pkt_file':(io.BytesIO(data),'lab.pkt'),**extra})
        result = upload(self.good).get_json()
        self.assertEqual(result['mode'], 'diagnostic')
        self.assertNotIn('config',result['devices'][0])
        self.assertEqual(upload(self.good,mode='reference',reference_file=(io.BytesIO(self.good),'answer.pkt')).status_code,200)
        rubric={'rules':[{'type':'device','device':'R1','points':10}]}
        response=upload(self.good,mode='rubric',rubric_file=(io.BytesIO(json.dumps(rubric).encode()),'rubric.json'))
        self.assertEqual(response.get_json()['score']['percent'],100)
        self.assertEqual(upload(self.good,mode='reference').status_code,400)
        self.assertEqual(upload(b'bad').status_code,400)
        self.assertEqual(client.post('/api/labs/analyze',headers={'X-CSRF-Token':token},data={'pkt_file':(io.BytesIO(self.good),'lab.pka')}).status_code,400)
        self.assertEqual(client.get('/lab-check').status_code,200)
        self.assertEqual(client.get('/labs/rubric-example.json').status_code,200)

    def test_challenge_checks_do_not_accept_missing_values_or_wrong_interface(self):
        topology = parse_topology(lab_xml())
        expected = [{'department':'IT','network_id':'192.168.1.0','prefix':24,'gateway':'192.168.1.1','subnet_mask':'255.255.255.0'}]
        self.assertTrue(_check_pc_network(topology,{},expected)[0])
        topology['pcs'][0]['networks'][0]['gateway'] = ''
        self.assertFalse(_check_pc_network(topology,{},expected)[0])
        wrong = [{**expected[0],'gateway':'192.168.1.254'}]
        self.assertFalse(_check_router_gateway(topology,wrong)[0])
        topology['routers'][0]['interfaces']=[{'name':'GigabitEthernet0/0.10','ip':'10.0.0.1','mask':'255.255.255.0','vlan':'10','shutdown':False},{'name':'GigabitEthernet0/0.20','ip':'192.168.1.1','mask':'255.255.255.0','vlan':'20','shutdown':False}]
        self.assertFalse(_check_subinterface(topology,{'department':'IT','vlan':10},expected+[{'department':'Other'}])[0])


if __name__ == '__main__':
    unittest.main()

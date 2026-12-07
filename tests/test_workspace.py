import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app as website
import project_store
from ui_copy import AZ, EN


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        website.app.config.update(TESTING=True)
        self.client = website.app.test_client()
        self.temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent, prefix="workspace-test-")
        self.store = patch.object(project_store, "PROJECTS_DIR", Path(self.temp.name))
        self.store.start()
        website.app.config['WORKSPACE_DATABASE'] = str(Path(self.temp.name)/'workspace.sqlite3')

    def post(self, path, **kwargs):
        self.client.get('/')
        with self.client.session_transaction() as state:
            token=state['csrf_token']
        return self.client.post(path, headers={'X-CSRF-Token':token}, **kwargs)

    def tearDown(self):
        self.store.stop()
        assert Path(self.temp.name).resolve().parent == Path(__file__).resolve().parent
        self.temp.cleanup()

    def test_workspace_pages_and_empty_states(self):
        for path in ("/", "/planner", "/designer", "/radar", "/projects", "/settings", "/reports", "/configurations"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertIn(b'workspace.css', response.data)
        self.assertIn("Əvvəl şəbəkə planı yarat", self.client.get("/reports").text)
        self.assertEqual(set(AZ), set(EN))
        self.assertEqual(EN["cloud"], "Cloud export")
        self.assertEqual(self.client.get('/demo').status_code, 200)
        radar = self.post('/api/conflict-radar', json={'use_current_plan':True}).get_json()
        with self.client.session_transaction() as state:
            expected = {f"{r['network_id']}/{r['prefix']}" for r in state['results']}
        self.assertEqual({row['cidr'] for row in radar['preview']}, expected)

    def test_invalid_calculation_returns_editable_form(self):
        response = self.post("/calculate", data={"base_network": "bad", "dep_name": "IT", "dep_count": "30"})
        self.assertEqual(response.status_code, 200)
        self.assertIn('id="calc-form"', response.text)

    def test_plan_tabs_exports_and_saved_project_roundtrip(self):
        with patch.object(website, "send_reports_to_telegram", return_value=(False, "")), patch.object(website, "send_telegram_report", return_value=(False, "")), patch.object(website, "generate_excel"), patch.object(website, "generate_engine_pdf"):
            response = self.post("/calculate", data={"base_network": "10.0.0.0/24", "dep_name": ["IT", "Sales"], "dep_count": ["40", "20"]})
        self.assertEqual(response.status_code, 200)
        self.assertIn('data-tab-panel="overview"', response.text)
        for path in ("/result", "/configurations", "/reports", "/topology", "/api/policy-report", "/api/decision-ledger", "/api/change-ticket", "/handover"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)
        self.assertIn('standalone-radar-form', self.client.get('/radar').text)
        radar = self.post('/api/conflict-radar', json={'base_network':'10.0.0.0/24', 'departments':[{'name':'IT','count':40}], 'existing_subnets':'10.0.0.0/26'}).get_json()
        self.assertEqual(radar['status'], 'critical')
        self.post("/projects/save", data={"name": "Office plan"})
        with self.client.session_transaction() as state:
            owner = state["project_owner"]
            state.pop("results")
        saved = project_store.list_projects(owner)[0]
        self.assertEqual(saved["name"], "Office plan")
        self.assertEqual(len(saved["results"]), 2)
        self.post(f'/projects/{saved["id"]}/open')
        with self.client.session_transaction() as state:
            self.assertEqual(state["base_network"], "10.0.0.0/24")
        other = website.app.test_client()
        self.assertNotIn("Office plan", other.get("/projects").text)
        other.post(f'/projects/{saved["id"]}/open')
        with other.session_transaction() as state:
            self.assertNotIn("results", state)

    def test_legacy_pages_render_in_new_shell(self):
        for path in ("/ipv6", "/ipam", "/ai", "/ccna", "/ccna/learn", "/ccna/learn/networking", "/ccna/labs", "/ccna/adaptive", "/ccna/leaderboard", "/challenges", "/challenges/single-subnet-basics", "/soc", "/notes", "/interview", "/portfolio"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_academy_real_progress_and_future_pro_button(self):
        module = website.get_module('networking')
        first_step, next_step = module['steps'][:2]
        with self.client.session_transaction() as state:
            state['ccna_curriculum_progress'] = {'networking': [first_step['id'], 'unknown-step']}
        response = self.client.get('/ccna')
        self.assertEqual(response.status_code, 200)
        self.assertIn(f'/ccna/learn/networking#step-{next_step["id"]}', response.text)
        self.assertIn('1 / 12', response.text)
        self.assertIn('/pro', response.text)
        self.assertEqual(self.client.get('/teacher').status_code,403)
        self.assertEqual(self.client.get('/hr').status_code,403)
        self.assertIn('href="/pro"', response.text)
        self.assertIn('value="exam"', response.text)
        self.assertIn('value="review"', response.text)
        self.assertIn('value="topic"', response.text)


if __name__ == "__main__":
    unittest.main()

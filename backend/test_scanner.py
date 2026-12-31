import asyncio
import unittest
from io import BytesIO

from fastapi import HTTPException, UploadFile

from backend.main import MAX_FILE_SIZE, analyze_code, scan_file


class ScannerTests(unittest.TestCase):
    def test_safe_parameterized_query_has_no_findings(self):
        result = analyze_code(
            "safe.py",
            'def get_user(cursor, name):\n'
            '    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))\n',
        )

        self.assertEqual(result["findings"], [])
        self.assertEqual(result["severity_counts"], {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
        })

    def test_detects_requested_categories_and_deduplicates_locations(self):
        code = (
            'password = "sample-password"\n'
            'aws_key = "AKIAIOSFODNN7EXAMPLE"\n'
            'source = input()\n'
            'query = "SELECT * FROM users WHERE name = \'" + source\n'
            'cursor.execute(query)\n'
            'eval(source)\n'
            'exec(source)\n'
            'pickle.loads(source)\n'
            'yaml.load(source)\n'
            'hashlib.md5(source)\n'
            'tempfile.mktemp()\n'
            'subprocess.run(source, shell=True)\n'
            'subprocess.run(["echo", "ok"], shell=True)\n'
            'os.system(source)\n'
            'open(source)\n'
            'archive.extractall(destination)\n'
        )
        result = analyze_code("unsafe.py", code)
        issues = {finding["issue"] for finding in result["findings"]}

        self.assertEqual(
            issues,
            {
                "Hardcoded Credential",
                "Exposed API Key",
                "Possible SQL Injection",
                "Dangerous Code Execution",
                "Insecure Deserialization",
                "Weak Cryptography",
                "Unsafe File Handling",
                "Insecure Subprocess Usage",
                "Command Injection",
                "Potential Path Traversal",
            },
        )
        self.assertEqual(result["total_issues"], len(result["findings"]))
        self.assertEqual(
            result["total_issues"],
            sum(result["severity_counts"].values()),
        )
        self.assertTrue(all(finding["description"] and finding["suggested_fix"] for finding in result["findings"]))

    def test_ignores_placeholder_credentials_and_safe_hashes(self):
        result = analyze_code(
            "safe.py",
            'api_key = "your_api_key"\n'
            'digest = hashlib.sha256(data).hexdigest()\n',
        )

        self.assertEqual(result["findings"], [])

    def test_scan_response_has_utc_timestamp_and_static_analysis_note(self):
        result = analyze_code("clean.py", "print('hello')\n")

        self.assertEqual(result["filename"], "clean.py")
        self.assertTrue(result["scan_date"].endswith("+00:00"))
        self.assertIn("potential issues", result["analysis_note"])

    def test_upload_rejects_non_python_empty_and_oversized_files(self):
        with self.assertRaises(HTTPException) as invalid_type:
            asyncio.run(scan_file(UploadFile(filename="source.txt", file=BytesIO(b"print(1)"))))
        self.assertEqual(invalid_type.exception.status_code, 400)

        with self.assertRaises(HTTPException) as empty_file:
            asyncio.run(scan_file(UploadFile(filename="empty.py", file=BytesIO(b" \n"))))
        self.assertEqual(empty_file.exception.status_code, 400)

        with self.assertRaises(HTTPException) as oversized_file:
            asyncio.run(scan_file(
                UploadFile(filename="large.py", file=BytesIO(b"x" * (MAX_FILE_SIZE + 1)))
            ))
        self.assertEqual(oversized_file.exception.status_code, 413)

    def test_upload_returns_scan_result_for_python_file(self):
        result = asyncio.run(
            scan_file(UploadFile(filename="safe.py", file=BytesIO(b"print('ok')\n")))
        )

        self.assertEqual(result["filename"], "safe.py")
        self.assertEqual(result["total_issues"], 0)


if __name__ == "__main__":
    unittest.main()

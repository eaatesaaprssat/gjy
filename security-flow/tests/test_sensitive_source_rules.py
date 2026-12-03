import json
import re
import unittest
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[2]


CASES = {
    "java-analyzer": {
        "NETWORK": ["HttpServletRequest.getParameter", "okhttp3.ResponseBody.string", "ConsumerRecord.value"],
        "FILE": ["java.nio.file.Files.readString", "FileInputStream.read", "ObjectInputStream.readObject"],
        "DATABASE": ["java.sql.ResultSet.getString", "JdbcTemplate.queryForObject", "MongoTemplate.findOne"],
    },
    "python-analyzer": {
        "NETWORK": ["socket.recv", "response.text", "aiohttp.ClientResponse.json", "request.get_json"],
        "FILE": ["open.read", "Path.read_text", "json.load", "pickle.load"],
        "DATABASE": ["cursor.fetchall", "Result.scalar_one", "objects.filter", "redis.get"],
    },
    "c-cpp-analyzer": {
        "NETWORK": ["recvfrom", "SSL_read", "boost::asio::read", "mg_read"],
        "FILE": ["fread", "pread", "std::getline", "ReadFile"],
        "DATABASE": ["sqlite3_column_text", "mysql_fetch_row", "PQgetvalue", "SQLGetData"],
    },
}

PROTECTION_SCENARIOS = {
    "java-analyzer": {
        "cache.flow.json": ["Cache.put", "RedisTemplate.set", "MemcachedClient.set"],
        "backup.flow.json": ["Files.copy", "ZipOutputStream.write", "ObjectOutputStream.writeObject"],
        "export.flow.json": ["CSVPrinter.printRecord", "Workbook.write", "ServletOutputStream.write"],
    },
    "python-analyzer": {
        "cache.flow.json": ["cache.set", "redis.set", "pymemcache.set_many"],
        "backup.flow.json": ["shutil.copy2", "Connection.backup", "ZipFile.writestr"],
        "export.flow.json": ["csv.writerow", "DataFrame.to_csv", "StreamingResponse"],
    },
    "c-cpp-analyzer": {
        "cache.flow.json": ["redisCommand", "memcached_set", "QCache.insert"],
        "backup.flow.json": ["sqlite3_backup_step", "filesystem.copy", "archive_write_data"],
        "export.flow.json": ["fwrite", "nlohmann.dump", "QJsonDocument.toJson"],
    },
}


class SensitiveSourceRuleTest(unittest.TestCase):
    def test_storage_and_transport_have_three_researched_source_domains(self):
        for analyzer, domains in CASES.items():
            for filename in ("storage.flow.json", "transport.flow.json"):
                path = PROJECT / analyzer / "rules" / "data_protection" / filename
                rule = json.loads(path.read_text(encoding="utf-8"))
                grouped = {}
                for event in rule["EVENTS"]["SOURCES"]:
                    grouped.setdefault(event.get("origin"), []).append(event)
                self.assertEqual(set(domains), set(grouped), f"{path} source domains")
                for origin, examples in domains.items():
                    for api in examples:
                        self.assertTrue(
                            any(re.search(event["api"], api, re.I) for event in grouped[origin]),
                            f"{path.name} {origin}: {api}",
                        )

    def test_buffer_filling_c_sources_bind_the_output_argument(self):
        path = PROJECT / "c-cpp-analyzer" / "rules" / "data_protection" / "storage.flow.json"
        sources = json.loads(path.read_text(encoding="utf-8"))["EVENTS"]["SOURCES"]
        network = next(event for event in sources if event["origin"] == "NETWORK" and "recv" in event["api"])
        file_source = next(event for event in sources if event["origin"] == "FILE" and "fread" in event["api"])
        self.assertEqual(1, network["argument"])
        self.assertEqual(0, file_source["argument"])

    def test_cache_backup_and_export_rules_cover_researched_sinks(self):
        for analyzer, files in PROTECTION_SCENARIOS.items():
            for filename, examples in files.items():
                path = PROJECT / analyzer / "rules" / "data_protection" / filename
                rule = json.loads(path.read_text(encoding="utf-8"))
                sinks = rule["EVENTS"]["SINKS"]
                self.assertTrue(rule["EVENTS"]["SOURCES"], str(path))
                self.assertTrue(rule["EVENTS"]["PROTECTORS"], str(path))
                for api in examples:
                    self.assertTrue(
                        any(re.search(event["api"], api, re.I) for event in sinks),
                        f"{path.name}: {api}",
                    )

    def test_new_rules_are_separate_data_protection_specs(self):
        expected = {"CACHE", "BACKUP", "EXPORT"}
        for analyzer in PROTECTION_SCENARIOS:
            observed = set()
            for filename in PROTECTION_SCENARIOS[analyzer]:
                path = PROJECT / analyzer / "rules" / "data_protection" / filename
                rule = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual("DATA_PROTECTION", rule["CATEGORY"])
                observed.add(rule["ID"].rsplit("-", 1)[-1])
            self.assertEqual(expected, observed)


if __name__ == "__main__":
    unittest.main()

"""CI-only checks of actual browser downloads, no artifacts uploaded."""
import json, os, pathlib, zipfile, xml.etree.ElementTree as ET
import jsonschema
root=pathlib.Path(os.environ["RUNNER_TEMP"])
sarif=json.loads((root/"depscope-m8.sarif").read_text())
schema=json.loads((root/"sbom-schemas/sarif-2.1.0.json").read_text())
jsonschema.Draft7Validator(schema).validate(sarif)
assert sarif["version"]=="2.1.0" and sarif["runs"][0]["results"]
assert all("locations" not in r for r in sarif["runs"][0]["results"])
with zipfile.ZipFile(root/"depscope-m8.xlsx") as z:
    assert z.testzip() is None
    ns={"s":"http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    names=[x.attrib["name"] for x in ET.fromstring(z.read("xl/workbook.xml")).findall(".//s:sheet",ns)]
    assert names==["Coverage","Fix First","SBOM inventory","Package assessments","Dependency review","Secret review","Container review","Malicious package review"],names
    for path in z.namelist():
        if path.endswith(".xml"):
            doc=ET.fromstring(z.read(path))
            assert not doc.findall(".//s:f",ns)
print("PASS browser SARIF schema and 8-sheet XLSX package/CRC/XML/no formulas")

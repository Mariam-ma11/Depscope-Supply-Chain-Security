"""Validate only generated normalized exports from the browser, not original Syft artifacts."""
import json, os, pathlib, jsonschema
root=pathlib.Path(os.environ["RUNNER_TEMP"])
schemas=root/"sbom-schemas"
def read(path): return json.loads(path.read_text())
store={}
for path in schemas.glob("*.json"):
    data=read(path)
    for key in (data.get("$id"),"http://cyclonedx.org/schema/"+path.name,"https://cyclonedx.org/schema/"+path.name,path.name,path.as_uri()):
        if key:store[key]=data
for format,name in [("cyclonedx","bom-1.6.schema.json"),("spdx","spdx-2.3.json")]:
    schema=read(schemas/name)
    resolver=jsonschema.RefResolver.from_schema(schema,store=store)
    jsonschema.Draft7Validator(schema,resolver=resolver).validate(read(root/f"depscope-{format}.json"))
    print("PASS actual browser export official JSON schema:",format)

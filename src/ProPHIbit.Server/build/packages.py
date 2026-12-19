"""Lists what a Presidio container is made of, for the About page. Runs inside that container's image during the build."""
import json
import platform
import tomllib
from importlib.metadata import distributions

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

with open("/app/pyproject.toml", "rb") as file:
    project = tomllib.load(file)["project"]

installed = {canonicalize_name(d.metadata["Name"]): d for d in distributions()}


def needed(requirements, extras=()):
    """The installed packages that a list of requirements asks for on this system."""
    found = {}
    for text in requirements or []:
        requirement = Requirement(text)
        wanted = requirement.marker is None or any(requirement.marker.evaluate({"extra": extra}) for extra in ("", *extras))
        name = canonicalize_name(requirement.name)
        if wanted and name in installed:
            found.setdefault(name, set()).update(requirement.extras)
    return found


# The image installs Presidio with its "server" extra, starts it with Poetry, and adds a language model.
roots = needed(project["dependencies"] + project["optional-dependencies"]["server"] + ["poetry"])
for name, package in installed.items():
    if any(entry.group == "spacy_models" for entry in package.entry_points):
        roots.setdefault(name, set())

extras, packages, queue = {}, {}, list(roots.items())
while queue:
    name, wanted = queue.pop(0)
    if name in packages and wanted <= extras[name]:
        continue
    extras[name] = extras.get(name, set()) | wanted
    children = needed(installed[name].requires, extras[name])
    packages[name] = {"version": installed[name].version, "dependencies": sorted(children)}
    queue.extend(children.items())

# Anything left over, such as pip, is listed too.
others = set(installed) - set(packages)
packages.update({name: {"version": installed[name].version, "dependencies": []} for name in others})
print(json.dumps({
    "version": project["version"],
    "python": platform.python_version(),
    "dependencies": sorted(others.union(roots)),
    "packages": packages,
}))

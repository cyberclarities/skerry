# Skerry architecture model

Skerry 1.11.2 described in ArchiMate 3.1, in two files with the same content:

| File | Format | How to load it |
|---|---|---|
| `skerry.archimate` | Archi native | Archi: File → Open |
| `skerry-archimate.xml` | Open Group Model Exchange | Archi: File → Import → Open Exchange XML Model. Sparx EA, BiZZdesign and other tools: their "ArchiMate Exchange Format" import |

Opening the `.xml` file with File → Open in Archi fails with "Package with
uri 'http://www.opengroup.org/xsd/archimate/3.0/' not found." That is Archi
reading an exchange file as a native model. Use Import, or open the
`.archimate` file instead.

The model was built by reading the source tree, not from memory or marketing
copy, and every element carries a `Source` property naming the file it came
from.

The file validates against the Open Group `archimate3_Diagram.xsd`, and every
relationship was checked against Archi's own relationship table before it was
written, so the import should not drop anything.

## What is in it

164 elements, 334 relationships, 8 views.

| View | What it answers |
|---|---|
| 1. Motivation | Why Skerry exists, and the rules it holds itself to |
| 2. Capabilities and Business Processes | Who does what, and what it touches |
| 3. Application Cooperation | Every external system Skerry talks to, and which way data moves |
| 4. Application Structure and Data | The internal modules and the 18 database tables |
| 5. Application Services Supporting the Business | Which service backs which piece of the work |
| 6. Scheduled and Background Processing | Everything that runs without a person pressing a button |
| 7. Technology and Deployment | Docker Compose on one host; Caddy by default, Stile Nginx as the alternative |
| 8. Layered Overview | Business, application, and technology on one page |

The layouts are grid-placed by the generator. They are readable, but expect
to drag a few boxes in Archi before anything goes in front of leadership.

## Modeling choices worth knowing

- **Risk Owner and Action Owner are business roles, not users.** In the code
  they are free-text fields on a risk, not accounts. Viewer, Operator, and
  Administrator are the roles that map to logins.
- **The containers are Nodes, nested in the Docker Host Node.** Gunicorn,
  Flask, SQLite and Caddy are System Software inside them.
- **Each database table is a Data Object,** realized by the
  `risk_register.db` artifact. Foreign keys are drawn as associations.
- **External systems are Application Components with an `Ownership: External`
  property,** each with the one interface Skerry actually calls.
- **The known limitations from the README are modeled,** as an Assessment and
  two Constraints tied to the parts they constrain. They are architecture,
  not footnotes.

## Regenerating

The model is generated, so it drifts from the code unless someone reruns it.
The generator (`model_data.py` and `generate.py`) is not in this folder; ask
for it if you want it checked in beside the model and rerun on each release.

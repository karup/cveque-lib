# Environment data

An entity is a thing someone can drag into their environment: a firewall, a
Linux system, a database. The entities, the weakness groups, the CISA decision
table, the file parsers, the kinds and jobs of things (`places.json`), the
plain words a weakness allows (`does.json`) and the first page's layouts
(`layouts.json`) all live in this folder, as data; there is no code
to write. After every change run, from the repository:

    python -m cveque_lib check-environment

It checks every field and runs the examples through the rules below, and
reports every problem at once. Give it a folder to check a copy of these files
instead of the shipped ones.

## How an entity changes a deadline

There are no weights. For every CVE the tool answers four questions and looks
the result up in the published CISA decision table (BOD 26-04, table 1): is it
being used in attacks, can attackers reach it, can the attack be automated,
how bad would it be. An entity can only change an answer through its
attributes:

| Attribute | Question it changes |
|---|---|
| `traits`, `stops` | Can attackers reach it? |
| `value` | How bad would it be? |

You never write how much an entity matters. The page works that out by judging
everything with and without it.

## Fields of an entity (a role)

| Field | Needed | Meaning |
|---|---|---|
| `id` | yes | Lower case, digits and `_`, 2 to 24 characters |
| `name` | yes | What people call it, up to 24 characters, no brand names |
| `group` | yes | `net`, `guard`, `run`, `app`, `data`, `dev` or `ops`. Only sets the colour |
| `value` | yes | What an attacker gains by taking it over: `low` (one device), `medium` (one ordinary system), `high` (many systems or important data), `very high` (all accounts, secrets or machines) |
| `icon` | unless `no_icon` | One SVG path for a 24 by 24 grid, drawn as a line 1.7 wide, not filled |
| `no_icon` | no | `true` when the entity needs no icon: the icon rule does not apply. Any entity may carry it (the Linux entity does). Only the checker reads it; the served environment never shows it |
| `aliases` | no | Other names people search for or use in files. Each alias or id belongs to one entity only. If a name you need is taken, say so and let a maintainer move it |
| `tags` | no | What a person types or how a team groups things: at most 12, each 2 to 24 lower case letters, digits, space and `.` `+` `-`. A tag may repeat across entries; a tag that repeats this entry's own name or an alias is an error. No marketing words |
| `does` | with `stops` | One or two short sentences, up to 140 characters. Welcome on every entity. Do not promise protection that `stops` does not have |
| `traits` | no | See below |
| `stops` | no | See below. Only for things that hold back attacks |
| `examples` | with `stops` | See below |
| `goes_with` | no | Ids often used together with it. Shown as suggestions |
| `products` | no | Ids from the `products` list |

Traits, use only what is true for nearly every product of this kind:

| Trait | Meaning |
|---|---|
| `in_front` | Stands between the internet and the systems behind it. With `passes_traffic` and no `stops` it changes no priority. Without `passes_traffic` attackers have to take it over first |
| `passes_traffic` | Hands requests on. Reaching it does not mean having taken it over |
| `part_of_host` | Lives inside another system, like a library or an operating system |
| `answers_web` | Normally answers web requests itself |
| `admin_only` | Made for staff, not for visitors |
| `holds_data` | Keeps data that is hard to replace. A backup makes its loss less serious |
| `patched_by_provider` | The provider installs the updates (mostly for products) |

## Things that hold back attacks

A `stops` **without** `weakness` takes the systems behind it off the public
internet and so changes the deadline; a `stops` **with** `weakness` is a filter
and only changes the order; `value` only changes the order.

`stops` compares attributes of the CVE and of the system behind the entity.
Everything you list has to be true:

| Field | Meaning |
|---|---|
| `target_answers_web` | `true`: only helps systems that answer web requests. `false`: only helps the others |
| `weakness` | A group from `weakness_groups`, a list of CWE numbers |
| `why` | The reason shown to people, up to 70 characters, no full stop |

Be careful here: a wrong `stops` tells someone that an urgent flaw can wait. If
you are not sure, leave it out. Something that only watches, records or raises
alarms stops nothing.

Give at least two `examples`: one flaw that is held back and, if the rule has
conditions, one that is not. `on` is the id of the system that has the flaw.

    "examples": [
      {"flaw": {"cwe": 89, "account": "none"}, "on": "webapp", "held": true},
      {"flaw": {"cwe": 416, "account": "none"}, "on": "webapp", "held": false}
    ]

## Products

A product is a brand or a distribution: `id`, `name`, `role` (the entity it
belongs to), and if known `image` (names of container images), `traits`,
`goes_with`, `aliases`, `order`, `repos`, `repo_tags` and `cpe` (`vendor:product` as NVD writes
it). Without `image` the id is looked for in image names; use `"image": []`
for something that never runs as a container. A brand is always a product,
never an alias. Never guess a `cpe`; leave it out, and a product left out
of the look-up says "not looked up" rather than "nothing found" (a
distribution with one cpe and two CVEs would read as safe when it is not).
Add the product's id to `products` of its entity too. A product's
`aliases` are unique across entities and products, like an entity's; the
product's own id is not one of them (the Docker and Kubernetes products
have always shared their id with an entity alias).

`order` is an optional number, a tie-break only: a consumer shows the
releases of one product (the Windows releases) newest first with it, and
it is used only when everything else is equal. It changes no priority and
no placement.

`repos` names the GitHub repos that hold the product's own code
(`["php/php-src"]`), so a person who adds that repo also gets the CVEs of
the product. Only the project's own repo or its own mirror, checked by hand:
never a fork, a plugin or a package that only uses the product. `repo_tags`
says what stands before the version in its release tags (`["php-"]` for
`php-8.5.14`); a tag that is the version itself always counts. Any other tag
gives no version, and the answer is then "check by hand", never "not
affected".

A product may also carry `cpe_not`: a list of `{"cpe": …, "reason": …}` for a
cpe name the product deliberately does not look up under, with the reason in
one line. The list is global: one product omitting a name decides it for all.

`entities.json` also holds a file-wide `not_offered`: a list of
`{"name": …, "reason": …}` for a cpe name no product offers at all, with a
short reason. A `name` is a prefix of a cpe id, so `"qualcomm:"` covers a
whole vendor and `"hikvision:ds-2cd"` a beginning of its product names; it
may not hold whitespace. It is read only by `check-products`, never served.

`python -m cveque_lib check-products` reads the snapshot and, for every
product, lists its cpe names with the CVEs each holds and the number of
**different** CVEs it covers (a CVE under two names is one CVE), then every
similar name no product covers yet, when that name holds more than a tenth
of the different CVEs. Two lists are part of "clean" as well, so a name no
product was asked to cover is still decided: every cpe name with a CVE CISA
added to its known exploited list in the last two years, and the 60 names
with the most CVEs published in the last two years. A name in either list
is decided when a product covers it, when a `cpe_not` or the file-wide
`not_offered` names it (or a prefix of it). The command is clean when every
similar name and every name in the two lists is decided. The snapshot is
read read-only; no network.

## One product under several names: joined.json

NVD spreads one product over several names: an old vendor name, a typing
mistake, a sold company. `joined.json` says which names are one product, so
a person who picks the first hit of the search still gets the CVEs:

    {"version": 1, "joined": [
      {"id": "sudo_project:sudo", "same": ["todd_miller:sudo", "sudo:sudo"]},
      {"id": "mozilla:firefox_esr", "see": ["mozilla:firefox"]}]}

- `same`: other names of the very same product, with the same version
  numbers. It works in both directions: a lookup of any name judges the
  whole group, and a search gives the group as one hit (the group id, with
  `also` the other names and `cves` the number of different CVEs of the
  whole group).
- `see`: a near relative whose CVEs may apply. It works one way only, from
  the `id` to those named; the relative's rows can never say more than a
  maybe (reason `version`), never an affected, and a "no" of one counts
  nothing. A CVE that names its repair in the version's own line (the same
  first number) at or below the version counts nothing either: Firefox ESR
  140.12.0 and a CVE repaired in 140.12.0 and in 152.0.

A product stands in at most one `same` group; there are no chains and no
wildcards. The checker refuses a name that is not one exact `vendor:product`
id, an id used twice, a product in two `same` groups or a `see` that points
at itself or at another `see`.

Join two names only when they are one product with one way of counting its
versions: the myPRO Manager is not myPRO, and Kerberos under `mit:kerberos`
writes `5-1.16` where `mit:kerberos_5` writes `1.16`. A group whose product
names really differ also has to be named in `lib/tests/test_joined.py`, so
somebody has looked at it.

The lookup widens a system's products by their group before it judges
anything; the 40-product limit still counts the products asked for. The
exported environment file carries `joined` with the `cves` of each group, so
a page without a server can do the same; `GET /environment` itself does not
carry it.

## Tags

A tag is what a person types into the search box or how a team groups things:
`"self-hosted"`, `"firewall"`, `"palo alto"`. It is not a marketing word and
not a brand claim. Rules:

- At most 12 tags per entity or product; each 2 to 24 characters, lower case
  letters, digits, space and `.` `+` `-`.
- A tag may repeat across entries (that is the point: `"firewall"` on many
  firewalls). A tag that repeats the entry's own name or one of its aliases is
  an error.
- A tag used only once is a hint, not an error: `check-environment` prints it
  after the "are fine" line. Share it with a kindred entry, or drop it.

One example each. A new entity, a CMS:

    {"id":"cms","name":"CMS","group":"app","aliases":["content-management"],
     "tags":["cms","web","self-hosted"],"value":"medium", ...}

A new product, Pan-OS:

    {"id":"pan_os","name":"PAN-OS","role":"firewall",
     "cpe":["paloaltonetworks:pan-os"],"tags":["palo alto","firewall","network"]}

## Adding entities with an AI

Give it this file and `entities.json`, and this request:

> Add these entities to entities.json: (your list). Follow README.md. Do not
> change existing entries.
> Do not add `stops` unless the entity really blocks attacks for nearly every
> product of its kind.
> Add `tags` only where they help a person find the entry: what a person types
> or how a team groups things, never a marketing word.
> Run `python -m cveque_lib check-environment` until it reports no
> problems. For every value, trait and `stops` you set, give me one sentence
> saying why.

The checker finds format mistakes and rules that contradict their own examples.
It cannot know whether an example is true, so a person has to read every new
`stops` and `value`.

## What kind of thing it is: places.json

A product or a package gets a **kind**: what it is (`web`, `cms`,
`language`, `lib-frame`, ...), never where someone runs it. The file holds:

| Field | Meaning |
|---|---|
| `kinds` | `id` (2 to 24 characters, lower case, digits, `_` and `-`), `name`, and `patterns`: regular expressions searched case-insensitively |
| `jobs` | the same shape; a job is what a library does (`lib-parse`, `lib-data`, ...), found from a package name |
| `boxes` | the entity id to the kinds and jobs that can stand in its box on the first page; `GET /environment` serves them as `places` (below) |
| `roles` | the entity role of a product to its kind (`"webserver": "web"`) |
| `names` | display-name exceptions, keyed by the lower case "vendor product" (`"vercel next.js": "Next.js"`) |

`boxes` answers "which CVEs could be yours" for a box the user drew and
that holds no product yet. `GET /environment` serves the result as
`places`, in the order of `entities.json`: for every entity, its line in
`boxes`, else the one kind of its role (`roles`), else no key. An entity
without either has none. The checker refuses a key that is no entity, a
kind that exists nowhere (`lib` is allowed: it is the library kind the
overview answers with, though it is in neither table), an empty list and
a kind listed twice. `boxes` changes no priority and no placement; it
only says what could stand where.

`GET /overview` works a CVE out in this order: the products of
`entities.json` first (a product there has the kind of its role, through
`roles`), then the product against the kinds, the packages against the
jobs and the kinds, the product against the jobs, `lib` when there is a
package, and finally the first 150 characters of the description against
the kinds. **The description never makes something a library with a
job.** Null is an honest answer and is counted; it is never guessed.

The checker compiles every pattern and checks that every kind a layout
accepts exists here.

## What a weakness allows: does.json

One entry per CWE number: the plain words the weakness allows a person to
do (`"89": "read or change the database"`). `GET /overview` shows them as
`can` for a CVE whose weakness fact names that number, and null when the
number is not in the table. The words are never invented: add an entry
here and it shows up; leave a number out and it stays null.

## The first page's layouts: layouts.json

The pictures of a typical setup the first page arranges CVEs in:

| Field | Meaning |
|---|---|
| `id` | `saas`, `app`, `office` or `way` |
| `name` | what people call it |
| `top` | the label of the top row (`"Internet"`) |
| `use` | one short sentence, or null |
| `by` | `kind` or `way`: what the cells accept |
| `rows` | rows of cells: `{"name", "accepts": [...], "size": 1|2|3}` |
| `start` | no, the small drawing of where the traffic comes in; see below |

`accepts` holds values of `kind` (from `places.json`) or of `way`
(`direct`, `account`, `click`, `open`, `near`, `in`). In one layout a kind
belongs to one place only; the checker says so otherwise. A layout only
arranges CVEs, it never changes a priority, and a new layout is data: it
needs no code.

A `start` is an optional drawing of the way in and the dependencies, for
the kind layouts (`saas`, `app`, `office`); the `way` layout has none. It
is `{"systems": [{"id", "kind", "name"}, …], "uses": [["internet", "lb"],
…]}`. Each system has a unique `id` (lower case, digits and `_`), a `kind`
that is an entity id, and a short `name`. Each `use` is a pair of an `id`
or the fixed `"internet"`, which is never listed as a system. The checker
tests the ids, the kinds, the double links and the links to a system that
is not in the drawing. It goes out with the layouts in `GET /environment`
and in the export. The database, the backup and the user directory are
never a direct link of the internet: they sit behind the systems the
internet reaches first.

## Where this comes from

- The idea of generic types with aliases and yes/no attributes follows
  [Threagile](https://github.com/Threagile/threagile) (MIT licence).
- The decision table is CISA's, from BOD 26-04 (public domain, US government
  work).
- The kinds, jobs and layouts of the first page are this project's own
  tables, worked out from the landing page mock.
- How `value` becomes the "how bad" answer is this project's own choice.

# Environment data

An entity is a thing someone can drag into their environment: a firewall, a
Linux system, a database. The entities, the weakness groups, the CISA decision
table and the file parsers all live in this folder, as data; there is no code
to write. After every change run, from the repository:

    python -m cve_prioritizer_serve check-environment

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
| `icon` | yes | One SVG path for a 24 by 24 grid, drawn as a line 1.7 wide, not filled |
| `aliases` | no | Other names people search for or use in files. Each alias or id belongs to one entity only. If a name you need is taken, say so and let the owner of the file move it |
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
`goes_with` and `cpe` (`vendor:product` as NVD writes it). Without `image` the
id is looked for in image names; use `"image": []` for something that never
runs as a container. A brand is always a product, never an alias. Never guess a
`cpe`; leave it out. Add the product's id to `products` of its entity too.

## Adding entities with an AI

Give it this file and `entities.json`, and this request:

> Add these entities to entities.json: (your list). Follow README.md. Do not
> change existing entries.
> Do not add `stops` unless the entity really blocks attacks for nearly every
> product of its kind.
> Run `python -m cve_prioritizer_serve check-environment` until it reports no
> problems. For every value, trait and `stops` you set, give me one sentence
> saying why.

The checker finds format mistakes and rules that contradict their own examples.
It cannot know whether an example is true, so a person has to read every new
`stops` and `value`.

## Where this comes from

- The idea of generic types with aliases and yes/no attributes follows
  [Threagile](https://github.com/Threagile/threagile) (MIT licence).
- The decision table is CISA's, from BOD 26-04 (public domain, US government
  work).
- How `value` becomes the "how bad" answer is this project's own choice.

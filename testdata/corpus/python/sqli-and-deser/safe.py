# SPDX-License-Identifier: Apache-2.0
# cursor.execute("SELECT * FROM users WHERE id = " + uid)
# eval(expr); pickle.loads(blob); yaml.load(blob)
import yaml


def query_and_parse_safe(cursor, uid: str, raw: str):
    cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))
    doc = yaml.safe_load(raw)
    doc2 = yaml.load(raw, Loader=yaml.SafeLoader)
    return doc, doc2

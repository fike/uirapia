# SPDX-License-Identifier: Apache-2.0
import pickle
import yaml


def query_and_eval_unsafe(cursor, uid: str, expr: str, blob: bytes):
    cursor.execute("SELECT * FROM users WHERE id = " + uid)
    result = eval(expr)
    obj = pickle.loads(blob)
    doc = yaml.load(blob)
    return result, obj, doc

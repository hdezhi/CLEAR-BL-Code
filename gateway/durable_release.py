"""Durable dispatcher and atomic SQLite mock actuator.

The caller supplies the permit and terminal assignment after verifying the
receipt and its finality. The mock models an effect, with no physical gate.
"""

from contextlib import closing
import json
from pathlib import Path
import sqlite3


FIELDS=('chainId','contract','businessId','capability','terminal','beneficiary','job','location')


def payload(p):return json.dumps({k:p[k] for k in FIELDS},sort_keys=True,separators=(',',':'))


def identity(p):return f"{p['chainId']}:{p['contract']}:{p['capability']}"


def connect(p):
 c=sqlite3.connect(p,timeout=20);c.execute('PRAGMA journal_mode=WAL');c.execute('PRAGMA synchronous=FULL');return c


def dispatch(folder, permit, *, assigned_terminal):
 folder=Path(folder);p=json.loads(Path(permit).read_text());key=identity(p);body=payload(p)
 if not p['finalized'] or p['agreeingRPCs']<3 or p['terminal']!=assigned_terminal:raise ValueError('receipt provenance/terminal')
 with closing(connect(folder/'jobs.sqlite')) as j, closing(connect(folder/'actuator.sqlite')) as a:
  j.execute('CREATE TABLE IF NOT EXISTS jobs(task TEXT PRIMARY KEY, payload TEXT, done INT)')
  a.execute('CREATE TABLE IF NOT EXISTS effects(task TEXT PRIMARY KEY, payload TEXT, effects INT)')
  old=j.execute('SELECT payload FROM jobs WHERE task=?',(key,)).fetchone()
  if old and old[0]!=body:raise ValueError('conflicting task payload')
  with j:j.execute('INSERT OR IGNORE INTO jobs VALUES(?,?,0)',(key,body))
  if j.execute('SELECT done FROM jobs WHERE task=?',(key,)).fetchone()[0]:return
  with a:
   old=a.execute('SELECT payload FROM effects WHERE task=?',(key,)).fetchone()
   if old and old[0]!=body:raise ValueError('actuator payload mismatch')
   a.execute('INSERT OR IGNORE INTO effects VALUES(?,?,1)',(key,body))
  with j:j.execute('UPDATE jobs SET done=1 WHERE task=?',(key,))

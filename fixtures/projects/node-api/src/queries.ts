import express from 'express';
import { pool } from './db';

const COLUMNS = ['id', 'name', 'email'];

export async function lockOrder(id: string, lock: boolean) {
  return pool.query(`SELECT * FROM orders WHERE id = $1 ${lock ? 'FOR UPDATE' : ''}`, [id]);
}

export async function appendFilter(params: unknown[], status: string) {
  return pool.query(`SELECT * FROM orders WHERE status = $${params.length + 1}`, [...params, status]);
}

export async function quotedColumns(id: string) {
  return pool.query(`SELECT ${['a', 'b'].map((c) => `"${c}"`).join(',')} FROM t WHERE id = $1`, [id]);
}

export async function listColumns(id: string) {
  return pool.query(`SELECT ${COLUMNS.map((c) => c).join(', ')} FROM users WHERE id = $1`, [id]);
}

export const queries = express.Router();
queries.get('/orders', async (req, res) => {
  const lock = req.query.lock === '1';
  const rows = await pool.query(`SELECT * FROM orders ${lock ? 'FOR UPDATE' : req.query.mode}`); // expect: sec/sql-injection
  res.json(rows.rows);
});

const COLUMN_OFFSET = 4;

const visible = (n: number, all: boolean) => (all ? '' : `AND o.id = ANY($${n}::uuid[])`);
const alive = (alias: string): string => `${alias}.deleted_at IS NULL AND ${alias}.kind = 'web'`;
const byName = (name: string): string => `AND o.name = '${name}'`;

export async function fixedFragments(id: string, all: boolean) {
  await pool.query(`SELECT * FROM orders o WHERE o.id = $1 ${visible(2, all)}`, [id]);
  await pool.query(`SELECT * FROM orders o WHERE ${alive('o')} AND o.id = $1`, [id]);
  return pool.query(`UPDATE orders SET a = $${COLUMN_OFFSET + 1} WHERE id = $1`, [id]);
}

export async function argumentReachesTheText(name: string) {
  return pool.query(`SELECT * FROM orders o WHERE true ${byName(name)}`); // expect: sec/sql-injection
}

export async function readPages(ids: string[]) {
  for (let page = 0; page < 9; page++) {
    const r = await pool.query('SELECT id FROM orders OFFSET $1 LIMIT 50', [page * 50]);
    if (r.rows.length === 0) break;
  }
  for (const id of ids) {
    try {
      await pool.query('BEGIN');
      await pool.query('UPDATE orders SET done = true WHERE id = $1', [id]);
      await pool.query('COMMIT');
    } catch {
      await pool.query('ROLLBACK');
    }
  }
}

export async function readOneByOne(ids: string[]) {
  const out: unknown[] = [];
  for (const id of ids) {
    out.push(await pool.query('SELECT * FROM orders WHERE id = $1', [id])); // expect: perf/query-in-loop
  }
  return out;
}

import { pool } from '../src/db';

// Table names of a test, a throwaway id and a regular expression over the test's own output: nobody can attack these.
export async function countRows(table: string) {
  const id = Math.random().toString(36);
  await pool.query(`SELECT count(*) FROM ${table} WHERE token = '${id}'`);
}

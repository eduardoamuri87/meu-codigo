/**
 * Cache em memória com "stale-while-revalidate".
 *
 * O iugu leva de 1 a 25s por página e as varreduras completas (assinaturas,
 * clientes, faturas pagas de 13 meses) levam de 20 a 60s. A máquina do Fly fica
 * sempre de pé (min_machines_running = 1, suspende em vez de desligar), então
 * a memória sobrevive entre chamadas.
 *
 * - Dentro de `freshMs`: devolve o que tem, sem ir ao iugu.
 * - Entre `freshMs` e `staleMs`: devolve o que tem NA HORA e atualiza em
 *   segundo plano (a próxima chamada já pega o novo).
 * - Sem nada ou mais velho que `staleMs`: espera buscar.
 * - Chamadas simultâneas para a mesma chave compartilham a mesma busca.
 * - `invalidate(prefix)` descarta, para escritas feitas por este conector
 *   aparecerem na leitura seguinte.
 */

type Entry<T> = { at: number; value: T };

const store = new Map<string, Entry<unknown>>();
const inflight = new Map<string, Promise<unknown>>();
/** Sobe a cada invalidate: busca iniciada antes não grava resultado velho. */
let generation = 0;

function refresh<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const running = inflight.get(key) as Promise<T> | undefined;
  if (running) return running;
  const gen = generation;
  const p: Promise<T> = fn()
    .then((value) => {
      if (gen === generation) store.set(key, { at: Date.now(), value });
      return value;
    })
    .finally(() => {
      if (inflight.get(key) === p) inflight.delete(key);
    });
  inflight.set(key, p);
  return p;
}

export async function cached<T>(
  key: string,
  { freshMs, staleMs }: { freshMs: number; staleMs: number },
  fn: () => Promise<T>,
): Promise<{ value: T; ageSec: number; fromCache: boolean }> {
  const hit = store.get(key) as Entry<T> | undefined;
  const age = hit ? Date.now() - hit.at : Infinity;
  if (hit && age < freshMs) return { value: hit.value, ageSec: Math.round(age / 1000), fromCache: true };
  if (hit && age < staleMs) {
    refresh(key, fn).catch((e) => console.error(`[cache] falhou ao atualizar ${key}:`, e));
    return { value: hit.value, ageSec: Math.round(age / 1000), fromCache: true };
  }
  const value = await refresh(key, fn);
  return { value, ageSec: 0, fromCache: false };
}

export function invalidate(prefix: string) {
  generation++;
  for (const k of store.keys()) if (k.startsWith(prefix)) store.delete(k);
  for (const k of inflight.keys()) if (k.startsWith(prefix)) inflight.delete(k);
}

export const MIN = 60_000;
export const HOUR = 60 * MIN;

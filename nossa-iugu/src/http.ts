/**
 * Camada HTTP, copiada do amuri-money (lib/gateways/http.ts): o fetch do Node
 * não tem timeout default, e o iugu chega a levar 25s por página.
 */

export const REQUEST_TIMEOUT_MS = 60_000;

/**
 * Orçamento de uma operação inteira, incluindo todas as páginas.
 *
 * A janela de 24 meses da Iugu são 4 páginas; em paralelo isso fica na casa dos
 * 30 a 50s. Medido também: /v1/checkout/sessions da Stripe chegou a 10 páginas /
 * 21s. O teto existe para impedir que uma API pendurada trave o render para
 * sempre, não para cortar trabalho legítimo.
 */
export const OPERATION_BUDGET_MS = 120_000;

/** Teto de páginas por operação, para que um cursor bugado não rode para sempre. */
export const MAX_PAGES = 50;

export class Deadline {
  private readonly at: number;

  constructor(budgetMs: number = OPERATION_BUDGET_MS) {
    this.at = Date.now() + budgetMs;
  }

  remainingMs(): number {
    return this.at - Date.now();
  }

  expired(): boolean {
    return this.remainingMs() <= 0;
  }
}


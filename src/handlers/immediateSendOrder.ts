import { uniformInt } from "../cryptography/utils";

/**
 * The order of one immediate-delivery pass over a message's cells.
 *
 * Real cells go out in ascending index order, which is file order: the
 * receiver stores a received file only a bounded distance ahead of its
 * contiguous prefix (RECEIVE_WRITE_AHEAD_BYTES). Until 2026-11-28 a pass was a
 * uniform shuffle of every index, which put the first chunks a receiver got
 * anywhere in the file.
 *
 * Decoy cells take positions drawn uniformly at random among the pass's
 * sends, fresh for every pass: of the C(reals + decoys, decoys) ways to choose
 * which sends are decoys, each is equally likely. Slot by slot, with r reals
 * and d decoys still to place, the slot is a decoy with probability
 * d / (r + d), drawn with the unbiased WebCrypto `uniformInt`. Every cell is
 * one 65,490-byte frame with a fresh random nonce, so what a position in the
 * sequence could still reveal is whether that cell is real; with decoys placed
 * this way it does not. Among real cells, send order equals file order, which
 * the receiving peer learns from the decrypted metadata anyway.
 *
 * `decoys` keep their given order among themselves: they carry nothing.
 * `uniform(min, max)` returns an integer in [min, max); a test may pass its own.
 */
export const planImmediatePass = (
  reals: readonly number[],
  decoys: readonly number[],
  uniform: (min: number, max: number) => number = uniformInt,
): number[] => {
  const order: number[] = [];
  let real = 0;
  let decoy = 0;
  while (real < reals.length || decoy < decoys.length) {
    const realsLeft = reals.length - real;
    const decoysLeft = decoys.length - decoy;
    if (uniform(0, realsLeft + decoysLeft) < decoysLeft)
      order.push(decoys[decoy++]);
    else order.push(reals[real++]);
  }
  return order;
};

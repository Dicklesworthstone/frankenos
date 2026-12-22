/** Rectangles whose areas follow a list of weights, kept as close to square as they can be (Bruls et al., 2000). */
export interface Rect {
  x: number;
  y: number;
  w: number;
  h: number;
}
/** `weights` must run from the largest to the smallest. */
export function treemap(weights: number[], into: Rect): Rect[] {
  const total = weights.reduce((a, b) => a + b, 0);
  const areas = weights.map((v) => (v / total) * into.w * into.h);
  const out: Rect[] = [];
  let room = { ...into };
  const worst = (row: number[], side: number) => {
    const s = row.reduce((a, b) => a + b, 0);
    return Math.max((side * side * row[0]!) / (s * s), (s * s) / (side * side * row.at(-1)!));
  };
  for (let i = 0; i < areas.length; ) {
    const side = Math.min(room.w, room.h);
    const row = [areas[i]!];
    while (i + row.length < areas.length && worst([...row, areas[i + row.length]!], side) <= worst(row, side)) row.push(areas[i + row.length]!);
    const deep = row.reduce((a, b) => a + b, 0) / side;
    let along = 0;
    for (const a of row) {
      const long = a / deep;
      out.push(room.w >= room.h ? { x: room.x, y: room.y + along, w: deep, h: long } : { x: room.x + along, y: room.y, w: long, h: deep });
      along += long;
    }
    room = room.w >= room.h ? { x: room.x + deep, y: room.y, w: room.w - deep, h: room.h } : { x: room.x, y: room.y + deep, w: room.w, h: room.h - deep };
    i += row.length;
  }
  return out;
}

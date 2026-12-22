/**
 * What the opening figure asks the kernel to do: agents start, spend, reserve, start builds and
 * finish, and a visitor can stop them. It only chooses operations. Every number it reads back comes
 * from the engine.
 */
import type { KernelOp, State, Step } from "./client/engine";

export type Ask = (ops: KernelOp[], from: number) => Promise<Step[]>;
export interface Agent {
  name: string;
  region: number;
  /** The region of a build it started. */
  child?: { name: string; region: number };
  handle?: [slot: number, generation: number];
  say: string;
  stopping: boolean;
  work: number;
}
export interface Event {
  text: string;
  reply: string;
  bad: boolean;
  /** The region that wanted to spend. */
  region?: number;
}
type Job = Generator<KernelOp, void, Step>;

export const BUDGET = 256;
const NAMES = ["fix-tests", "docs", "refactor", "triage", "upgrade", "bench", "review", "changelog", "port-ui", "lint"];
const BUILDS = ["build", "test-run", "install"];

export class Machine {
  ops: KernelOp[] = [];
  state: State = { regions: [[-1, 0, BUDGET, BUDGET, 0, 0]], tickets: [], handles: [], objects: [] };
  agents: (Agent | undefined)[];
  /** The handle of the last agent that ended. */
  old?: [slot: number, generation: number];
  private jobs: Job[] = [];
  /** What the first job does next. */
  private next?: KernelOp;
  private started = 0;
  private names = new Map<number, string>([[0, "machine"]]);

  constructor(
    private ask: Ask,
    private random: () => number,
    slots = 6,
  ) {
    this.agents = Array(slots).fill(undefined);
  }

  /** Whether something that was begun or asked for is unfinished. */
  get busy() {
    return this.jobs.length > 0;
  }
  private pick = (n: number) => Math.floor(this.random() * n);
  private region = (id: number) => this.state.regions[id]!;

  /** Runs one operation. Returns nothing when the budget was used up and a new machine began. */
  async step(): Promise<Event | undefined> {
    while (!this.next) {
      if (!this.jobs.length) {
        const job = this.plan();
        if (!job) {
          this.reset();
          return undefined;
        }
        this.jobs.push(job);
      }
      this.advance();
    }
    const op = this.next;
    const text = this.describe(op);
    const [step] = await this.ask([...this.ops, op], this.ops.length);
    this.ops.push(op);
    this.state = step!.state;
    this.advance(step);
    const reply = step!.refused ?? (step!.value !== undefined ? `value ${step!.value}` : "ok");
    return { text, reply, bad: step!.refused !== undefined, region: op[0] === "spend" ? op[1] : undefined };
  }
  /** Takes the jobs on to the next operation, and drops the ones that have none left. */
  private advance(result?: Step) {
    for (let given = result; this.jobs.length; given = undefined) {
      const { done, value } = this.jobs[0]!.next(given!);
      if (!done) {
        this.next = value as KernelOp;
        return;
      }
      this.jobs.shift();
    }
    this.next = undefined;
  }

  stop(slot: number) {
    const agent = this.agents[slot];
    if (!agent || agent.stopping) return;
    agent.stopping = true;
    agent.say = "stopping";
    this.jobs.push(this.end(slot, "stopped"));
  }
  /** Asks for more than an agent has left. */
  overspend(slot: number) {
    const agent = this.agents[slot];
    if (!agent || agent.stopping) return;
    const machine = this;
    this.jobs.push(
      (function* (): Job {
        // Read when the operation runs: the agent may have spent since the button was pressed, or ended.
        if (machine.agents[slot] !== agent || agent.stopping) return;
        const free = machine.region(agent.region)[3];
        agent.say = `asks for ${free + 40}`;
        yield ["spend", agent.region, free + 40];
        agent.say = "refused";
      })(),
    );
  }
  /** Uses the handle of an agent that has ended. */
  tryOld() {
    const old = this.old;
    if (old)
      this.jobs.push(
        (function* (): Job {
          yield ["read", ...old];
        })(),
      );
  }

  private reset() {
    this.ops = [];
    this.state = { regions: [[-1, 0, BUDGET, BUDGET, 0, 0]], tickets: [], handles: [], objects: [] };
    this.agents.fill(undefined);
    this.names = new Map([[0, "machine"]]);
    this.old = undefined;
  }

  private describe(op: KernelOp) {
    const [verb, a, b] = op;
    const name = (id: number) => this.names.get(id) || "build";
    switch (verb) {
      case "carve":
        return `carve(${name(a!)}, ${b})`;
      case "spend":
      case "reserve":
        return `${verb}(${name(a!)}, ${b})`;
      case "commit":
      case "abort":
        return `${verb}(${name(this.state.tickets[a!]![0])}, ${this.state.tickets[a!]![1]})`;
      case "create":
        return `open(${name(a!)})`;
      case "read":
        return `read(handle ${a}, gen ${b})`;
      default:
        return `${verb}(${name(a!)})`;
    }
  }

  /** The next thing that happens when nobody has asked for anything. */
  private plan(): Job | undefined {
    const free = this.region(0)[3];
    const live = this.agents.flatMap((a, i) => (a && !a.stopping ? [i] : []));
    const empty = this.agents.flatMap((a, i) => (a ? [] : [i]));
    // The engine replays the whole list each time, so a run is kept to a moderate length.
    const room = free >= 26 && this.ops.length < 700;
    if (empty.length && room && (live.length < 4 || this.random() < 0.3)) return this.start(empty[this.pick(empty.length)]!);
    if (!live.length) return undefined;
    return this.work(live[this.pick(live.length)]!);
  }

  private *start(slot: number): Job {
    const used = new Set(this.agents.map((a) => a?.name));
    const names = NAMES.filter((n) => !used.has(n));
    const name = names[this.started++ % names.length]!;
    const grant = Math.min(this.region(0)[3], 24 + 4 * this.pick(5));
    const { region } = yield ["carve", 0, grant];
    this.names.set(region!, name);
    const agent: Agent = { name, region: region!, say: `starts with ${grant}`, stopping: false, work: 0 };
    this.agents[slot] = agent;
    agent.handle = (yield ["create", region!, 40 + this.pick(50)]).handle;
  }

  private *work(slot: number): Job {
    const agent = this.agents[slot]!;
    const { region, child } = agent;
    const free = this.region(region)[3];
    agent.work++;
    if (child) {
      if (agent.work % 4 && this.region(child.region)[3] > 2) {
        const n = 1 + this.pick(2);
        agent.say = `${child.name} spends ${n}`;
        yield ["spend", child.region, n];
      } else {
        agent.say = `${child.name} is done`;
        yield* this.close(child.region);
        agent.child = undefined;
      }
      return;
    }
    const held = this.state.tickets.findIndex(([r, , d]) => r === region && d === 0);
    if (held >= 0) {
      const keep = this.random() < 0.7;
      const n = this.state.tickets[held]![1];
      agent.say = keep ? `commits ${n}` : `returns ${n}`;
      yield [keep ? "commit" : "abort", held];
    } else if (free < 6 || agent.work > 9) {
      agent.stopping = true;
      agent.say = "finished";
      yield* this.end(slot, "finished");
    } else if (free >= 14 && this.random() < 0.35) {
      const name = BUILDS[this.pick(BUILDS.length)]!;
      agent.say = `starts ${name}`;
      const r = (yield ["carve", region, 8]).region!;
      this.names.set(r, name);
      agent.child = { name, region: r };
    } else if (free >= 8 && this.random() < 0.45) {
      const n = 4 + this.pick(3);
      agent.say = `reserves ${n}`;
      yield ["reserve", region, n];
    } else {
      const n = 1 + this.pick(4);
      agent.say = `spends ${n}`;
      yield ["spend", region, n];
    }
  }

  /** Ends an agent and everything it started, children first. */
  private *end(slot: number, why: string): Job {
    const agent = this.agents[slot];
    if (!agent) return;
    yield* this.close(agent.region);
    agent.say = why;
    this.old = agent.handle ?? this.old;
    this.agents[slot] = undefined;
  }
  private *close(region: number): Job {
    yield ["cancel", region];
    yield* this.settle(region);
  }
  private *settle(region: number): Job {
    for (const [id, r] of this.state.regions.entries()) if (r[0] === region && r[1] !== 4) yield* this.settle(id);
    yield ["drain", region];
    for (const [id, [owner, , decision]] of this.state.tickets.entries()) if (owner === region && decision === 0) yield ["abort", id];
    yield ["finalize", region];
    yield ["close", region];
  }
}

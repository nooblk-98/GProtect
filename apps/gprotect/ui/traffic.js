const SAMPLES = 30;
/** A minute, because the figures arrive every two seconds. */
const MIN_GAP = 1000;
/** Bytes a second at the top of the graph when there is little traffic. */
const MIN_SCALE = 10_000;

/** Turns the totals so far into the speeds of the last minute. */
export class Traffic {
  #last = null;
  speeds = [];

  /** `time` is in milliseconds. */
  add(time, received, sent) {
    const last = this.#last;
    // The window also hears about other things in between.
    if (last && time - last.time < MIN_GAP) return;
    this.#last = { time, received, sent };
    if (!last) return;
    // The totals start again with a new tunnel.
    const speed = (now, before) => (Math.max(0, now - before) * 1000) / (time - last.time);
    this.speeds.push({ down: speed(received, last.received), up: speed(sent, last.sent) });
    if (this.speeds.length > SAMPLES) this.speeds.shift();
  }

  get latest() {
    return this.speeds.at(-1) ?? { down: 0, up: 0 };
  }

  /** The line of `key` as an SVG path in a box of this size, newest at the right. */
  line(key, width, height) {
    const top = Math.max(MIN_SCALE, ...this.speeds.flatMap(({ down, up }) => [down, up]));
    const first = SAMPLES - this.speeds.length;
    return this.speeds
      .map((speed, index) => {
        const x = ((first + index) / (SAMPLES - 1)) * width;
        const y = height - (speed[key] / top) * height;
        return `${index ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`;
      })
      .join("");
  }
}

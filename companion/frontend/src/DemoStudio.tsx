import { Select } from "./Select";
import { useState } from "react";
import {
  Pause,
  Play,
  RotateCcw,
  SkipForward,
  Sparkles,
  ArrowUpRight,
} from "lucide-react";
import { scenarios } from "./demo";
import type { Scenario } from "./demo";
import { link } from "./navigation";
export function DemoStudio({
  scenario,
  step,
  playing,
  onScenario,
  onStep,
  onPlay,
}: {
  scenario: Scenario;
  step: number;
  playing: boolean;
  onScenario: (s: Scenario) => void;
  onStep: (n: number) => void;
  onPlay: () => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const active = scenario !== "snapshot",
    config = scenarios[scenario],
    last = config.steps.length - 1;
  return (
    <section className="demo-studio" aria-label="Interactive demo studio">
      <div className="studio-compact">
        <span>
          <Sparkles size={16} />
          {active
            ? `Simulation: ${config.title} · step ${step + 1} of ${config.steps.length}`
            : "New here? Try a guided demo."}
        </span>
        <div>
          {active && (
            <button
              onClick={() => {
                onScenario("snapshot");
                setExpanded(false);
              }}
            >
              Exit simulation
            </button>
          )}
          <button
            aria-expanded={expanded}
            aria-controls="demo-controls"
            onClick={() => {
              setExpanded((v) => !v);
              if (playing) onPlay();
            }}
          >
            {expanded ? "Hide demo controls" : "Try a guided demo"}
          </button>
        </div>
      </div>
      {expanded && (
        <div id="demo-controls" className="reveal-content">
          <div className="studio-header">
            <div>
              <span className="studio-icon">
                <Sparkles size={17} />
              </span>
              <span>
                <b>Explore the story behind the signal</b>
                <small>
                  Interactive simulation · browser-only fixture changes
                </small>
              </span>
            </div>
            <label>
              <span className="sr-only">Demo scenario</span>
              <Select
                aria-label="Demo scenario"
                value={scenario}
                onChange={(e) => onScenario(e.target.value as Scenario)}
              >
                {Object.entries(scenarios).map(([id, s]) => (
                  <option value={id} key={id}>
                    {s.title}
                  </option>
                ))}
              </Select>
            </label>
          </div>
          {active ? (
            <>
              <div className="studio-story">
                <p>{config.description}</p>
                <a
                  href={link(
                    scenario === "india"
                      ? "mum-metal-01"
                      : scenario === "rollout"
                        ? "atlas-bm-02"
                        : "nebula-vm-02",
                    scenario === "rollout" ? "plugins" : "overview",
                  )}
                >
                  Inspect affected asset <ArrowUpRight size={14} />
                </a>
              </div>
              <div
                className="studio-timeline"
                role="group"
                aria-label="Simulation stages"
              >
                {config.steps.map((label, i) => (
                  <button
                    key={label}
                    aria-pressed={step === i}
                    onClick={() => onStep(i)}
                  >
                    <span>{i + 1}</span>
                    {label}
                  </button>
                ))}
              </div>
              <div className="studio-controls">
                <button onClick={onPlay} disabled={step === last && !playing}>
                  {playing ? <Pause size={14} /> : <Play size={14} />}{" "}
                  {playing ? "Pause story" : "Play story"}
                </button>
                <button
                  disabled={step === last}
                  onClick={() => onStep(step + 1)}
                >
                  <SkipForward size={14} /> Next stage
                </button>
                <button onClick={() => onStep(0)}>
                  <RotateCcw size={14} /> Replay
                </button>
                <span role="status">
                  {playing
                    ? "Advancing every 4 seconds"
                    : step === last
                      ? "Story complete — explore the final state"
                      : "Paused — explore this state"}
                </span>
              </div>
            </>
          ) : (
            <p className="studio-intro">
              Choose a guided scenario to explore a plugin rollout or a stale
              agent. Every change stays inside this demo.
            </p>
          )}
        </div>
      )}
    </section>
  );
}

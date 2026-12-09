import { Dices, Eye, EyeOff, Shuffle, Undo2 } from "lucide-react";
import { useRef, useState, type KeyboardEvent } from "react";
import { HankoSeal, type HankoState } from "./HankoSeal";
import { generateHankoPalette, makeHankoSeed, type HankoColorVariant } from "./generateHankoPath";

type Props = {
  color: string;
  seed: string;
  onColorChange: (color: string) => void;
  onSeedChange: (seed: string) => void;
};

function swatchPaint(color: string) {
  const gradient = color.match(/^linear\((#[\da-f]{6}),(#[\da-f]{6})\)$/i);
  return gradient ? `linear-gradient(135deg, ${gradient[1]}, ${gradient[2]})` : color;
}

function chooseRandom<T>(items: T[]) {
  const randomValue = new Uint32Array(1);
  crypto.getRandomValues(randomValue);
  return items[randomValue[0] % items.length];
}

const PREVIEW_STATES: { state: HankoState; label: string }[] = [
  { state: "idle", label: "Ready" },
  { state: "preparing", label: "Preparing" },
  { state: "authenticating", label: "Authenticating" },
  { state: "stamping", label: "Accepted" },
  { state: "error", label: "Not accepted" },
];

export function SealCustomizer({ color, seed, onColorChange, onSeedChange }: Props) {
  const [showPreview, setShowPreview] = useState(false);
  const [paletteSeed, setPaletteSeed] = useState(seed);
  const [previousPalette, setPreviousPalette] = useState<{ paletteSeed: string; color: string } | null>(null);
  const randomColorButton = useRef<HTMLButtonElement>(null);
  const [stampReplay, setStampReplay] = useState(0);
  const swatches = useRef<(HTMLButtonElement | null)[]>([]);
  const generatedPalette = generateHankoPalette(paletteSeed);
  const palette: HankoColorVariant[] = generatedPalette.some((variant) => variant.color === color)
    ? generatedPalette
    : [...generatedPalette, { name: "Current", color, kind: color.startsWith("linear(") ? "gradient" : "solid" }];

  function navigateColors(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    let step: number;
    switch (event.key) {
      case "ArrowLeft":
      case "ArrowUp":
        step = -1;
        break;
      case "ArrowRight":
      case "ArrowDown":
        step = 1;
        break;
      default:
        return;
    }
    event.preventDefault();
    const next = (index + step + palette.length) % palette.length;
    swatches.current[next]?.focus();
    onColorChange(palette[next].color);
  }

  function randomizePattern() {
    const nextSeed = makeHankoSeed();
    onSeedChange(nextSeed);
    setShowPreview(false);
  }

  function randomizeColor() {
    const nextPaletteSeed = makeHankoSeed();
    const nextPalette = generateHankoPalette(nextPaletteSeed);
    setPreviousPalette({ paletteSeed, color });
    setPaletteSeed(nextPaletteSeed);
    onColorChange(chooseRandom(nextPalette.slice(1)).color);
  }

  function undoRandomColor() {
    if (!previousPalette) return;
    setPaletteSeed(previousPalette.paletteSeed);
    onColorChange(previousPalette.color);
    setPreviousPalette(null);
    randomColorButton.current?.focus();
  }

  return <section className="seal-customizer" aria-label="Hanko appearance">
    <div className="seal-customizer-controls">
      <div className="seal-color-options" role="radiogroup" aria-label="Generated Hanko colors">
        {palette.map((variant, index) => <button
          key={variant.name}
          className="seal-color-choice"
          type="button"
          role="radio"
          ref={(button) => { swatches.current[index] = button; }}
          tabIndex={color === variant.color ? 0 : -1}
          onKeyDown={(event) => navigateColors(event, index)}
          aria-checked={color === variant.color}
          aria-label={variant.name}
          title={variant.name}
          onClick={() => onColorChange(variant.color)}
        ><span style={{ background: swatchPaint(variant.color) }} /></button>)}
      </div>
      <div className="seal-customizer-actions">
        <button ref={randomColorButton} className="seal-tool-button" type="button" onClick={randomizeColor}><Shuffle aria-hidden="true" /> Random color</button>
        {previousPalette && <button className="seal-tool-button" type="button" onClick={undoRandomColor}><Undo2 aria-hidden="true" /> Undo</button>}
        <button className="seal-tool-button" type="button" onClick={randomizePattern}><Dices aria-hidden="true" /> Random pattern</button>
        <button className="seal-tool-button" type="button" aria-expanded={showPreview} onClick={() => setShowPreview((visible) => !visible)}>
          {showPreview ? <EyeOff aria-hidden="true" /> : <Eye aria-hidden="true" />}
          {showPreview ? "Hide previews" : "Preview states"}
        </button>
      </div>
    </div>
    {showPreview && <div className="seal-animation-gallery" aria-label="Hanko sign-in animation states">
      {PREVIEW_STATES.map(({ state, label }) => <div className="seal-animation-card" key={state}>
        <HankoSeal key={`${seed}-${color}-${state === "stamping" ? stampReplay : state}`} state={state} size={72} color={color} seed={seed} title={`${label} Hanko preview`} />
        <span>{label}</span>
        {state === "stamping" && <button className="seal-tool-button" type="button" aria-label="Replay Accepted stamp"
          onClick={() => setStampReplay(count => count + 1)}>Replay</button>}
      </div>)}
    </div>}
  </section>;
}

// SPDX-License-Identifier: MPL-2.0

export interface ShortcutBinding {
  id: string;
  chord: string;
  description: string;
  handler: () => void;
}

export function normalizeChord(chord: string): string {
  const parts = chord
    .toLowerCase()
    .split("+")
    .map((p) => p.trim())
    .filter(Boolean);
  const mods: string[] = [];
  let key = "";
  for (const p of parts) {
    if (p === "ctrl" || p === "meta" || p === "mod") mods.push("mod");
    else if (p === "alt") mods.push("alt");
    else if (p === "shift") mods.push("shift");
    else key = p;
  }
  mods.sort();
  return [...mods, key].join("+");
}

export function eventToChord(e: {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  shiftKey?: boolean;
}): string {
  const mods: string[] = [];
  if (e.ctrlKey || e.metaKey) mods.push("mod");
  if (e.altKey) mods.push("alt");
  if (e.shiftKey && e.key !== "?" && e.key.length > 1) mods.push("shift");
  mods.sort();
  return [...mods, e.key.toLowerCase()].join("+");
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!target || typeof target !== "object") return false;
  const el = target as { tagName?: string; isContentEditable?: boolean };
  if (el.isContentEditable) return true;
  const tag = (el.tagName || "").toUpperCase();
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
}

export class ShortcutsRegistry {
  private readonly bindings = new Map<string, ShortcutBinding>();

  register(binding: ShortcutBinding): () => void {
    const key = normalizeChord(binding.chord);
    if (this.bindings.has(key)) {
      throw new Error(`Shortcut conflict: "${binding.chord}" (${key}) is already bound`);
    }
    this.bindings.set(key, { ...binding, chord: key });
    return () => {
      this.bindings.delete(key);
    };
  }

  list(): ShortcutBinding[] {
    return Array.from(this.bindings.values());
  }

  handleKeyEvent(e: {
    key: string;
    ctrlKey?: boolean;
    metaKey?: boolean;
    altKey?: boolean;
    shiftKey?: boolean;
    target?: EventTarget | null;
    preventDefault?: () => void;
  }): boolean {
    if (isEditableTarget(e.target ?? null)) return false;
    const chord = eventToChord(e);
    const match = this.bindings.get(chord);
    if (!match) return false;
    e.preventDefault?.();
    match.handler();
    return true;
  }
}

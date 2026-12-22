// SPDX-License-Identifier: MPL-2.0

import { signal, type Signal } from "@lit-labs/signals";

export type ToastTone = "info" | "ok" | "warn" | "err";

export interface ToastItem {
  id: string;
  tone: ToastTone;
  message: string;
}

export class ToastStore {
  readonly items: Signal.State<ToastItem[]> = signal<ToastItem[]>([]);
  private seq = 0;

  push(message: string, tone: ToastTone = "info", durationMs = 5000): string {
    const id = `toast-${++this.seq}`;
    this.items.set([...this.items.get(), { id, tone, message }]);
    if (durationMs > 0) {
      setTimeout(() => this.dismiss(id), durationMs);
    }
    return id;
  }

  dismiss(id: string) {
    this.items.set(this.items.get().filter((t) => t.id !== id));
  }
}

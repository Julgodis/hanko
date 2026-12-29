import { useState } from "react";

// Keep explicit choices by stable record ID. A reload after a conflict applies
// the same choices to the new list without undoing unrelated changes.
export function useMembershipDraft<T extends { id: string }>(records: T[], initial: string[], value: (item: T) => string) {
  const [choices, setChoices] = useState(new Map<string, boolean>());
  const saved = new Set(initial);
  const selected = new Set(saved);
  const pending = records.filter(record => choices.has(record.id) && choices.get(record.id) !== saved.has(value(record)));
  for (const record of pending) {
    if (choices.get(record.id)) selected.add(value(record));
    else selected.delete(value(record));
  }

  function choose(record: T, checked: boolean) {
    setChoices(current => {
      const next = new Map(current);
      if (checked === saved.has(value(record))) next.delete(record.id);
      else next.set(record.id, checked);
      return next;
    });
  }
  return { saved, selected, pending, choose, reset: () => setChoices(new Map()) };
}

import { useId, useLayoutEffect, useRef, type ReactNode } from "react";

export function AdminDialog({ title, busy, onDismiss, children }: {
  title: string; busy: boolean; onDismiss: () => void; children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useLayoutEffect(() => {
    const dialog = ref.current!;
    dialog.showModal();
    dialog.querySelector<HTMLElement>("[data-initial-focus]")?.focus();
    return () => dialog.close();
  }, []);

  return <dialog ref={ref} className="admin-dialog" aria-labelledby={titleId} onCancel={event => {
    event.preventDefault();
    if (!busy) onDismiss();
  }}>
    <h2 id={titleId}>{title}</h2>
    {children}
  </dialog>;
}

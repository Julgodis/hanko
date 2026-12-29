import { ChevronLeft, ChevronRight } from "lucide-react";
import { useEffect, useRef, type ReactNode } from "react";

// An even page keeps both columns filled in the tablet layout.
const PAGE_SIZE = 24;
type Paging = { page: number; setPage: (page: number) => void };

export type RecordTableProps<T> = {
  title: string;
  className: string;
  records: T[];
  rowKey: (record: T) => string;
  columns: { label: string; cell: (record: T) => ReactNode }[];
  actions?: (record: T) => ReactNode;
};

// Keep one set of interactive controls and table headers at all widths.
export function RecordTable<T>({ title, className, records, rowKey, columns, actions, paging }: RecordTableProps<T> & { paging?: Paging }) {
  const table = useRef<HTMLTableElement>(null);
  const pages = Math.ceil(records.length / PAGE_SIZE);
  const page = Math.min(paging?.page ?? 0, Math.max(0, pages - 1));
  const start = page * PAGE_SIZE;
  const rows = paging ? records.slice(start, start + PAGE_SIZE) : records;
  const name = title.toLowerCase();

  // Deleting the last item on a page or an invitation expiring can shrink the list.
  useEffect(() => {
    if (paging && paging.page !== page) paging.setPage(page);
  }, [paging, page]);

  function moveTo(next: number) {
    paging?.setPage(next);
    table.current?.focus({ preventScroll: true });
    table.current?.scrollIntoView({ block: "start" });
  }

  return <div className="admin-table-scroll">
    {paging && pages > 1 && <div className="table-pagination">
      <span aria-live="polite">{start + 1}–{start + rows.length} of {records.length}</span>
      <select aria-label={`${title} page`} value={page} onChange={event => paging.setPage(Number(event.target.value))}>
        {Array.from({ length: pages }, (_, index) => <option key={index} value={index}>Page {index + 1} of {pages}</option>)}
      </select>
    </div>}
    <table ref={table} className={`admin-table ${className}`} aria-label={title} tabIndex={paging && pages > 1 ? -1 : undefined}>
      <thead><tr>
        {columns.map(column => <th scope="col" key={column.label}>{column.label}</th>)}
        {actions && <th scope="col"><span className="sr-only">Actions</span></th>}
      </tr></thead>
      <tbody>{rows.map(record => <tr key={rowKey(record)}>
        {columns.map((column, index) => <td key={column.label}>
          {index > 0 && <span className="mobile-field-label" aria-hidden="true">{column.label}</span>}
          <div className="record-value">{column.cell(record)}</div>
        </td>)}
        {actions && <td className="record-actions"><div className="table-actions">{actions(record)}</div></td>}
      </tr>)}</tbody>
    </table>
    {paging && pages > 1 && <nav className="table-pagination" aria-label={`${title} pages`}>
      <button type="button" className="client-list-action" disabled={page === 0} aria-label={`Previous ${name} page`}
        onClick={() => moveTo(page - 1)}><ChevronLeft aria-hidden="true" />Previous</button>
      <button type="button" className="client-list-action" disabled={page + 1 === pages} aria-label={`Next ${name} page`}
        onClick={() => moveTo(page + 1)}>Next<ChevronRight aria-hidden="true" /></button>
    </nav>}
  </div>;
}

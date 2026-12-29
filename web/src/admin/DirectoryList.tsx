import { ListFilter, Search, X } from "lucide-react";
import { useId, useRef, useState, type ReactNode } from "react";
import { RecordTable, type RecordTableProps } from "../components/RecordTable";
import { directorySearch } from "../lib/directory";

// The dashboard owns these values so an editor round trip keeps the list in
// place. Searches may contain private information and stay out of URLs/storage.
export function useListFilter() {
  const [query, setQuery] = useState("");
  const [view, setView] = useState("");
  const [page, setPage] = useState(0);
  return {
    query, view, page, setPage,
    setQuery: (value: string) => { setQuery(value); setPage(0); },
    setView: (value: string) => { setView(value); setPage(0); },
  };
}

export type ListFilterState = ReturnType<typeof useListFilter>;

type Props<T> = RecordTableProps<T> & {
  filter: ListFilterState;
  searchHint: string;
  fields: (record: T) => (string | null)[];
  views: Record<string, (record: T) => boolean>;
  empty: string;
  anchor?: string;
  action?: ReactNode;
  feedback?: ReactNode;
};

export function DirectoryList<T>({ filter, searchHint, fields, views, empty, anchor, action, feedback, ...table }: Props<T>) {
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const { query, view, setQuery, setView } = filter;
  const { records, title } = table;
  const name = title.toLowerCase();
  const filtered = Boolean(query.trim() || view);
  const matches = directorySearch(query);
  const visible = filtered
    ? records.filter(record => (!view || views[view](record)) && matches(fields(record)))
    : records;

  function clearSearch() {
    setQuery("");
    input.current?.focus();
  }

  return <section className="directory-list" id={anchor} tabIndex={anchor ? -1 : undefined} aria-labelledby={id}>
    <div className="client-list-heading">
      <h2 id={id}>{title} <span aria-live="polite" aria-atomic="true">
        {filtered && records.length > 0 ? `${visible.length} of ${records.length}` : records.length}
      </span></h2>
      {action}
    </div>
    {feedback}
    {records.length === 0 ? <p className="admin-hint">{empty}</p> : <>
      <div className="directory-toolbar">
        <div className="directory-search">
          <Search aria-hidden="true" />
          <input ref={input} type="search" autoComplete="off" spellCheck={false} aria-label={`Search ${name}`}
            value={query} onChange={event => setQuery(event.target.value)} placeholder={searchHint} />
          {query && <button type="button" aria-label={`Clear ${name} search`} onClick={clearSearch}><X aria-hidden="true" /></button>}
        </div>
        <label className="directory-filter">
          <ListFilter aria-hidden="true" />
          <select aria-label={`Filter ${name}`} value={view} onChange={event => setView(event.target.value)}>
            <option value="">All {name}</option>
            {Object.keys(views).map(label => <option key={label}>{label}</option>)}
          </select>
        </label>
      </div>
      {visible.length > 0 ? <RecordTable {...table} records={visible} paging={filter} /> :
        <div className="directory-empty">
          <p>No {name} match these filters.</p>
          <button type="button" className="client-list-action" onClick={() => { setView(""); clearSearch(); }}>Clear filters</button>
        </div>}
    </>}
  </section>;
}

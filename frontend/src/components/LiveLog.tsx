import { useEffect, useRef, useState } from "react";
import { liveEvents, WardenEvent } from "../api";

/** Live timeline of everything WARDEN does on this engagement (WebSocket). */
export default function LiveLog({ engagementId, onEvent }: { engagementId: number; onEvent?: (e: WardenEvent) => void }) {
  const [events, setEvents] = useState<WardenEvent[]>([]);
  const box = useRef<HTMLDivElement>(null);
  const cb = useRef(onEvent);
  cb.current = onEvent;

  useEffect(() => {
    setEvents([]);
    return liveEvents(engagementId, (e) => {
      setEvents((prev) => (prev.some((p) => p.id === e.id) ? prev : [...prev.slice(-999), e]));
      cb.current?.(e);
    });
  }, [engagementId]);

  useEffect(() => {
    box.current?.scrollTo({ top: box.current.scrollHeight });
  }, [events]);

  return (
    <div className="log" ref={box}>
      {events.map((e) => (
        <div key={e.id} className={`log-line ${e.level}`}>
          <span className="log-time">{new Date(e.created_at).toLocaleTimeString()}</span>
          <span className="log-type">{e.type}</span>
          <span>{e.message}</span>
        </div>
      ))}
      {events.length === 0 && <div className="muted">Waiting for events...</div>}
    </div>
  );
}

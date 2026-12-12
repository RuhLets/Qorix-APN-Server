import csv
import io
import threading
from collections import deque
from typing import Dict, List, Optional
_CSV_FIELDNAMES = ['id', 'timestamp', 'nas_ip', 'calling_station_id', 'result', 'assigned_ip', 'rejection_reason']

class RequestLog:

    def __init__(self, maxlen: int=5000) -> None:
        self._maxlen: int = maxlen
        self._log: deque = deque(maxlen=maxlen)
        self._lock: threading.Lock = threading.Lock()
        self._counter: int = 0

    def add(self, entry: Dict) -> None:
        with self._lock:
            self._counter += 1
            entry['id'] = self._counter
            self._log.append(entry)

    def load_initial(self, entries: List[Dict]) -> None:
        with self._lock:
            self._log.clear()
            max_id = 0
            for e in entries:
                eid = e.get('id', 0)
                if eid > max_id:
                    max_id = eid
                self._log.append(e)
            self._counter = max_id

    def clear(self) -> None:
        with self._lock:
            self._log.clear()
            self._counter = 0

    def get_all(self) -> List[Dict]:
        with self._lock:
            return list(reversed(self._log))

    def get_last(self, n: int) -> List[Dict]:
        with self._lock:
            tum_liste = list(self._log)
            son_n = tum_liste[-n:] if n < len(tum_liste) else tum_liste
            return list(reversed(son_n))

    def to_csv(self) -> str:
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=_CSV_FIELDNAMES, extrasaction='ignore', lineterminator='\n')
        writer.writeheader()
        for kayit in self.get_all():
            satir = {alan: kayit.get(alan, '') for alan in _CSV_FIELDNAMES}
            satir = {k: v if v is not None else '' for k, v in satir.items()}
            writer.writerow(satir)
        return output.getvalue()

    def __len__(self) -> int:
        with self._lock:
            return len(self._log)

    def __repr__(self) -> str:
        return f'RequestLog(maxlen={self._maxlen}, current={len(self)}, total_added={self._counter})'

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
logger = logging.getLogger(__name__)
MODE_WHITELIST = 'WHITELIST'
MODE_OPEN = 'OPEN'

class WhitelistManager:

    def __init__(self, default_mode: str = MODE_WHITELIST):
        self._mode = MODE_WHITELIST
        self._numbers: Dict[str, Dict[str, Any]] = {}
        logger.info('WhitelistManager başlatıldı. Güvenlik Modu: %s (Kalıcı Sıkı Yetkili Liste)', self._mode)

    @property
    def mode(self) -> str:
        return MODE_WHITELIST

    def set_mode(self, mode: str) -> None:
        self._mode = MODE_WHITELIST
        logger.info('[GÜVENLİK MODU] Sistem kalıcı olarak Sıkı Whitelist modundadır.')

    def is_authorized(self, calling_station_id: str) -> bool:
        if not calling_station_id:
            return False
        record = self._numbers.get(str(calling_station_id).strip())
        if record is None:
            logger.warning("[ERİŞİM REDDİ] Numara '%s' yetkili listede (Whitelist) kayıtlı değil.", calling_station_id)
            return False
        if not record.get('is_active', True):
            logger.warning("[ERİŞİM REDDİ] Numara '%s' yetkili listede ancak PASİF durumda.", calling_station_id)
            return False
        return True

    def add_number(self, calling_station_id: str, description: str='', is_active: bool=True, created_at: Optional[str]=None) -> Dict[str, Any]:
        cid = str(calling_station_id or '').strip()
        if not cid:
            raise ValueError('Calling-Station-ID bos olamaz.')
        if created_at is None:
            created_at = datetime.now(timezone.utc).isoformat()
        clean_desc = str(description or '').strip()
        record = {'calling_station_id': cid, 'description': clean_desc, 'is_active': bool(is_active), 'created_at': created_at}
        self._numbers[cid] = record
        logger.info('[YETKILI NUMARA EKLENDI] %s (%s) | Durum: %s', cid, description or 'Aciklamasiz', 'Aktif' if is_active else 'Pasif')
        return record

    def remove_number(self, calling_station_id: str) -> bool:
        cid = str(calling_station_id).strip()
        if cid in self._numbers:
            del self._numbers[cid]
            logger.info('[YETKILI NUMARA SILINDI] %s', cid)
            return True
        return False

    def toggle_status(self, calling_station_id: str, is_active: Optional[bool]=None) -> bool:
        cid = str(calling_station_id).strip()
        if cid not in self._numbers:
            raise KeyError(f"Numara '{cid}' yetkili listede bulunamadi.")
        if is_active is None:
            self._numbers[cid]['is_active'] = not self._numbers[cid]['is_active']
        else:
            self._numbers[cid]['is_active'] = bool(is_active)
        new_status = self._numbers[cid]['is_active']
        logger.info('[DURUM DEGISTI] %s -> %s', cid, 'Aktif' if new_status else 'Pasif')
        return new_status

    def update_description(self, calling_station_id: str, description: str='') -> Dict[str, Any]:
        cid = str(calling_station_id).strip()
        if cid not in self._numbers:
            raise KeyError(f"Numara '{cid}' yetkili listede bulunamadi.")
        clean_desc = str(description or '').strip()
        self._numbers[cid]['description'] = clean_desc
        logger.info('[ACIKLAMA GUNCELIENDI] %s -> %s', cid, clean_desc or 'Aciklamasiz')
        return self._numbers[cid]

    def list_numbers(self) -> List[Dict[str, Any]]:
        return list(self._numbers.values())

    def get_number(self, calling_station_id: str) -> Optional[Dict[str, Any]]:
        return self._numbers.get(str(calling_station_id).strip())

    def count(self) -> int:
        return len(self._numbers)

    def active_count(self) -> int:
        return sum((1 for n in self._numbers.values() if n.get('is_active', True)))

    def __repr__(self) -> str:
        return f'WhitelistManager(mode={self._mode}, total={self.count()}, active={self.active_count()})'

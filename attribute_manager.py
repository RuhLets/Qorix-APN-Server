import copy
import logging
from typing import Any, Dict, Optional
logger = logging.getLogger(__name__)
ATTR_CHECK = 'check'
ATTR_REPLY = 'reply'

class AttributeManager:
    _DEFAULT_KEY = 'DEFAULT'

    def __init__(self):
        self._profiles: Dict[str, Dict[str, Dict[str, Any]]] = {self._DEFAULT_KEY: {ATTR_CHECK: {'Auth-Type': 'Accept'}, ATTR_REPLY: {'Service-Type': 'Framed-User', 'Framed-Protocol': 'PPP', 'Framed-IP-Netmask': '255.255.255.255', 'Fall-Through': 'no'}}}
        logger.info('AttributeManager başlatıldı. DEFAULT profil yüklendi: %s', list(self._profiles[self._DEFAULT_KEY].keys()))

    def _ensure_profile(self, calling_station_id: str) -> None:
        if calling_station_id not in self._profiles:
            self._profiles[calling_station_id] = {ATTR_CHECK: {}, ATTR_REPLY: {}}
            logger.debug('Yeni kullanıcı profili oluşturuldu: %s', calling_station_id)

    def _get_profile(self, calling_station_id: str) -> Dict[str, Dict[str, Any]]:
        return self._profiles.get(calling_station_id, {ATTR_CHECK: {}, ATTR_REPLY: {}})

    def set_default_reply(self, attributes: Dict[str, Any], replace: bool = False) -> None:
        if replace:
            self._profiles[self._DEFAULT_KEY][ATTR_REPLY] = copy.deepcopy(attributes)
        else:
            self._profiles[self._DEFAULT_KEY][ATTR_REPLY].update(attributes)
        logger.info('DEFAULT Reply attributeları güncellendi: %s', list(attributes.keys()))

    def set_default_check(self, attributes: Dict[str, Any], replace: bool = False) -> None:
        if replace:
            self._profiles[self._DEFAULT_KEY][ATTR_CHECK] = copy.deepcopy(attributes)
        else:
            self._profiles[self._DEFAULT_KEY][ATTR_CHECK].update(attributes)
        logger.info('DEFAULT Check attributeları güncellendi: %s', list(attributes.keys()))

    def remove_default_reply(self, attr_name: str) -> bool:
        reply_attrs = self._profiles[self._DEFAULT_KEY][ATTR_REPLY]
        if attr_name in reply_attrs:
            del reply_attrs[attr_name]
            logger.info("DEFAULT Reply'dan silindi: '%s'", attr_name)
            return True
        logger.warning("DEFAULT Reply'da bulunamadı (silme): '%s'", attr_name)
        return False

    def remove_default_check(self, attr_name: str) -> bool:
        check_attrs = self._profiles[self._DEFAULT_KEY][ATTR_CHECK]
        if attr_name in check_attrs:
            del check_attrs[attr_name]
            logger.info("DEFAULT Check'ten silindi: '%s'", attr_name)
            return True
        logger.warning("DEFAULT Check'te bulunamadı (silme): '%s'", attr_name)
        return False

    def get_default_profile(self) -> Dict[str, Dict[str, Any]]:
        return copy.deepcopy(self._profiles[self._DEFAULT_KEY])

    def set_user_reply(self, calling_station_id: str, attributes: Dict[str, Any]) -> None:
        self._ensure_profile(calling_station_id)
        self._profiles[calling_station_id][ATTR_REPLY].update(attributes)
        logger.info("Kullanıcı '%s' Reply attributeları güncellendi: %s", calling_station_id, list(attributes.keys()))

    def set_user_check(self, calling_station_id: str, attributes: Dict[str, Any]) -> None:
        self._ensure_profile(calling_station_id)
        self._profiles[calling_station_id][ATTR_CHECK].update(attributes)
        logger.info("Kullanıcı '%s' Check attributeları güncellendi: %s", calling_station_id, list(attributes.keys()))

    def remove_user_reply(self, calling_station_id: str, attr_name: str) -> bool:
        profile = self._profiles.get(calling_station_id, {})
        reply = profile.get(ATTR_REPLY, {})
        if attr_name in reply:
            del reply[attr_name]
            logger.info("Kullanıcı '%s' Reply'dan silindi: '%s'", calling_station_id, attr_name)
            return True
        logger.warning("Kullanıcı '%s' Reply'ında bulunamadı (silme): '%s'", calling_station_id, attr_name)
        return False

    def remove_user_profile(self, calling_station_id: str) -> bool:
        if calling_station_id in self._profiles:
            del self._profiles[calling_station_id]
            logger.info("[ADMIN] Kullanıcı '%s' özel profili tamamen silindi.", calling_station_id)
            return True
        logger.warning("Kullanıcı '%s' için profil bulunamadı (silme).", calling_station_id)
        return False

    def get_merged_reply(self, calling_station_id: str) -> Dict[str, Any]:
        merged = copy.deepcopy(self._profiles[self._DEFAULT_KEY][ATTR_REPLY])
        user_reply = self._get_profile(calling_station_id).get(ATTR_REPLY, {})
        merged.update(user_reply)
        logger.debug('Birleştirilmiş Reply oluşturuldu. ID: %s | Attribute sayısı: %d', calling_station_id, len(merged))
        return merged

    def get_merged_check(self, calling_station_id: str) -> Dict[str, Any]:
        merged = copy.deepcopy(self._profiles[self._DEFAULT_KEY][ATTR_CHECK])
        user_check = self._get_profile(calling_station_id).get(ATTR_CHECK, {})
        merged.update(user_check)
        return merged

    def get_user_specific_reply(self, calling_station_id: str) -> Dict[str, Any]:
        return copy.deepcopy(self._profiles.get(calling_station_id, {}).get(ATTR_REPLY, {}))

    def get_user_reply(self, calling_station_id: str) -> Dict[str, Any]:
        return self.get_user_specific_reply(calling_station_id)

    def list_all_profiles(self) -> Dict[str, Dict[str, Dict[str, Any]]]:
        return copy.deepcopy(self._profiles)

    def has_user_profile(self, calling_station_id: str) -> bool:
        return calling_station_id in self._profiles

    def __repr__(self) -> str:
        user_count = len(self._profiles) - 1
        return f'AttributeManager(default_reply_attrs={len(self._profiles[self._DEFAULT_KEY][ATTR_REPLY])}, user_profiles={user_count})'

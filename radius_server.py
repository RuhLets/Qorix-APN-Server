import json
import logging
import time
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional
from attribute_manager import AttributeManager
from ip_manager import IPManager
from whitelist_manager import WhitelistManager, MODE_WHITELIST, MODE_OPEN
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(name)s: %(message)s', datefmt='%Y-%m-%d %H:%M:%S')
logger = logging.getLogger('Radius.Core')

class RadiusPacketCode(Enum):
    ACCESS_REQUEST = 1
    ACCESS_ACCEPT = 2
    ACCESS_REJECT = 3
    ACCOUNTING_REQUEST = 4
    ACCOUNTING_RESPONSE = 5
    ACCESS_CHALLENGE = 11
    STATUS_SERVER = 12
    STATUS_CLIENT = 13

class RadiusResponse:

    def __init__(self, code: RadiusPacketCode, calling_station_id: str, assigned_ip: Optional[str]=None, reply_attributes: Optional[Dict[str, Any]]=None, check_attributes: Optional[Dict[str, Any]]=None, rejection_reason: Optional[str]=None):
        self.code = code
        self.calling_station_id = calling_station_id
        self.assigned_ip = assigned_ip
        self.reply_attributes = reply_attributes or {}
        self.check_attributes = check_attributes or {}
        self.rejection_reason = rejection_reason
        self.timestamp = time.time()

    def is_accepted(self) -> bool:
        return self.code == RadiusPacketCode.ACCESS_ACCEPT

    def to_dict(self) -> Dict[str, Any]:
        return {'packet_code': self.code.name, 'packet_code_id': self.code.value, 'calling_station_id': self.calling_station_id, 'assigned_ip': self.assigned_ip, 'check_attributes': self.check_attributes, 'reply_attributes': self.reply_attributes, 'rejection_reason': self.rejection_reason, 'timestamp': self.timestamp}

    def to_json(self, indent: int=2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    def __repr__(self) -> str:
        return f'RadiusResponse(code={self.code.name}, id={self.calling_station_id!r}, ip={self.assigned_ip!r})'

class RadiusServer:

    def __init__(self, subnet: str='10.0.0.0/24', ip_manager: Optional[IPManager]=None, attr_manager: Optional[AttributeManager]=None, whitelist_manager: Optional[WhitelistManager]=None, request_log=None, syslog_forwarder=None, persistence=None):
        self.ip_manager = ip_manager or IPManager(subnet)
        self.attr_manager = attr_manager or AttributeManager()
        self.whitelist_mgr = whitelist_manager or WhitelistManager()
        self.request_log = request_log
        self.syslog_forwarder = syslog_forwarder
        self.persistence = persistence
        if self.persistence is not None:
            counts = self.persistence.get_radius_log_counts()
            self._request_counter = counts.get('total', 0)
            self._accept_counter = counts.get('accept', 0)
            self._reject_counter = counts.get('reject', 0)
        else:
            self._request_counter = 0
            self._accept_counter = 0
            self._reject_counter = 0
        logger.info('Kurumsal RADIUS AAA Sunucusu başlatıldı. İstekler: %d (Kabul: %d, Red: %d) | Havuz: %s | Güvenlik Modu: %s', self._request_counter, self._accept_counter, self._reject_counter, self.ip_manager.subnet, self.whitelist_mgr.mode)

    def _log_event(self, entry: Dict[str, Any]) -> None:
        if self.persistence is not None:
            try:
                db_id = self.persistence.save_radius_log(
                    timestamp=entry.get('timestamp', ''),
                    nas_ip=entry.get('nas_ip', ''),
                    calling_station_id=entry.get('calling_station_id', ''),
                    result=entry.get('result', ''),
                    assigned_ip=entry.get('assigned_ip'),
                    rejection_reason=entry.get('rejection_reason')
                )
                entry['id'] = db_id
            except Exception as e:
                logger.debug('RADIUS log SQLite kayit hatasi: %s', e)
        if self.request_log is not None:
            self.request_log.add(entry)
        if self.syslog_forwarder is not None:
            try:
                self.syslog_forwarder.forward_radius_event(entry)
            except Exception as e:
                logger.debug('Syslog iletim hatası: %s', e)

    def handle_access_request(self, request: Dict[str, Any]) -> RadiusResponse:
        self._request_counter += 1
        req_num = self._request_counter
        source_ip = request.get('client_ip') or request.get('NAS-IP-Address', 'unknown')
        logger.info('--- [İstek #%d] Access-Request alındı. İstemci IP: %s, Port: %s ---', req_num, source_ip, request.get('client_port') or request.get('NAS-Port', 'bilinmiyor'))
        calling_station_id = self._extract_calling_station_id(request)
        if calling_station_id is None:
            response = self._build_reject_response(calling_station_id='UNKNOWN', reason='Calling-Station-Id attribute eksik veya geçersiz.')
            self._log_event({'timestamp': datetime.now(timezone.utc).isoformat(), 'nas_ip': source_ip, 'calling_station_id': 'UNKNOWN', 'result': 'REJECT', 'assigned_ip': response.assigned_ip, 'rejection_reason': response.rejection_reason})
            return response
        logger.info('[İstek #%d] Calling-Station-Id: %s', req_num, calling_station_id)
        if not self.whitelist_mgr.is_authorized(calling_station_id):
            logger.warning('[İstek #%d] ACCESS-REJECT -> ID: %s | Yetkisiz erişim engellendi.', req_num, calling_station_id)
            response = self._build_reject_response(calling_station_id=calling_station_id, reason='Numara yetkili listede (Whitelist) bulunmuyor veya pasif durumda.')
            self._log_event({'timestamp': datetime.now().astimezone().isoformat(), 'nas_ip': source_ip, 'calling_station_id': calling_station_id, 'result': 'REJECT', 'assigned_ip': None, 'rejection_reason': response.rejection_reason})
            return response
        try:
            ip_changed = False
            had_existing_ip = self.ip_manager.get_ip(calling_station_id) is not None
            user_reply = self.attr_manager.get_user_specific_reply(calling_station_id)
            profile_ip = user_reply.get('Framed-IP-Address') if user_reply else None
            if profile_ip and profile_ip != '255.255.255.254' and self.ip_manager.is_ip_in_pools(profile_ip):
                if self.ip_manager.get_ip(calling_station_id) != profile_ip:
                    try:
                        self.ip_manager.assign_static_ip(calling_station_id, profile_ip)
                        ip_changed = True
                    except Exception as sync_err:
                        logger.warning('[İstek #%d] Profil sabit IP senkronizasyon uyarısı (%s -> %s): %s', req_num, calling_station_id, profile_ip, sync_err)
            assigned_ip = self.ip_manager.assign_ip(calling_station_id)
            logger.info('[İstek #%d] Kalıcı Sabit IP doğrulandı: %s -> %s', req_num, calling_station_id, assigned_ip)
        except RuntimeError as e:
            logger.error('[İstek #%d] IP atama hatası: %s', req_num, e)
            response = self._build_reject_response(calling_station_id=calling_station_id, reason=f'IP havuzu tükendi: {e}')
            self._log_event({'timestamp': datetime.now().astimezone().isoformat(), 'nas_ip': source_ip, 'calling_station_id': calling_station_id, 'result': 'REJECT', 'assigned_ip': None, 'rejection_reason': response.rejection_reason})
            return response
        # İlk kez IP aldıysa veya profil ile güncellendiyse kalıcı olarak veritabanına kaydet
        if self.persistence is not None and (not had_existing_ip or ip_changed):
            try:
                self.persistence.save_lease(calling_station_id, assigned_ip)
            except Exception as e:
                logger.debug('Kira persistence kayıt hatası: %s', e)
        check_attrs = self.attr_manager.get_merged_check(calling_station_id)
        reply_attrs = self.attr_manager.get_merged_reply(calling_station_id)
        reply_attrs['Framed-IP-Address'] = assigned_ip
        if not self.attr_manager.has_user_profile(calling_station_id):
            logger.info('[İstek #%d] Profil tipi: Sadece DEFAULT', req_num)
        else:
            logger.info('[İstek #%d] Profil tipi: Kullanıcıya Özel + DEFAULT', req_num)
        self._accept_counter += 1
        response = RadiusResponse(code=RadiusPacketCode.ACCESS_ACCEPT, calling_station_id=calling_station_id, assigned_ip=assigned_ip, reply_attributes=reply_attrs, check_attributes=check_attrs, rejection_reason=None)
        logger.info('--- [İstek #%d] ACCESS-ACCEPT -> ID: %s | IP: %s ---', req_num, calling_station_id, assigned_ip)
        self._log_event({'timestamp': datetime.now().astimezone().isoformat(), 'nas_ip': source_ip, 'calling_station_id': calling_station_id, 'result': 'ACCEPT', 'assigned_ip': response.assigned_ip, 'rejection_reason': None})
        return response

    def _extract_calling_station_id(self, request: Dict[str, Any]) -> Optional[str]:
        val = request.get('Calling-Station-Id') or request.get('Calling-Station-ID') or request.get('calling_station_id') or request.get('CallingStationId')
        if val is None:
            return None
        val_str = str(val).strip()
        return val_str if val_str else None

    def _build_reject_response(self, calling_station_id: str, reason: str) -> RadiusResponse:
        self._reject_counter += 1
        logger.warning('ACCESS-REJECT -> ID: %s | Sebep: %s', calling_station_id, reason)
        return RadiusResponse(code=RadiusPacketCode.ACCESS_REJECT, calling_station_id=calling_station_id, assigned_ip=None, reply_attributes={'Reply-Message': reason}, check_attributes={}, rejection_reason=reason)

    def admin_change_ip(self, calling_station_id: str, new_ip: Optional[str]=None) -> str:
        return self.ip_manager.change_ip(calling_station_id, new_ip)

    def admin_revoke_ip(self, calling_station_id: str) -> Optional[str]:
        return self.ip_manager.revoke_ip(calling_station_id)

    def admin_set_global_reply(self, attributes: Dict[str, Any]) -> None:
        self.attr_manager.set_default_reply(attributes)

    def admin_set_user_reply(self, calling_station_id: str, attributes: Dict[str, Any]) -> None:
        self.attr_manager.set_user_reply(calling_station_id, attributes)

    def admin_remove_user_profile(self, calling_station_id: str) -> bool:
        return self.attr_manager.remove_user_profile(calling_station_id)

    def admin_add_pool(self, subnet: str):
        return self.ip_manager.add_pool(subnet)

    def admin_remove_pool(self, subnet: str, force: bool=False):
        return self.ip_manager.remove_pool(subnet, force=force)

    def admin_list_pools(self) -> list:
        return self.ip_manager.list_pools()

    def admin_add_authorized_number(self, calling_station_id: str, description: str='', is_active: bool=True):
        return self.whitelist_mgr.add_number(calling_station_id, description, is_active)

    def admin_remove_authorized_number(self, calling_station_id: str) -> bool:
        return self.whitelist_mgr.remove_number(calling_station_id)

    def admin_toggle_authorized_number(self, calling_station_id: str, is_active: Optional[bool]=None) -> bool:
        return self.whitelist_mgr.toggle_status(calling_station_id, is_active)

    def admin_update_authorized_number_description(self, calling_station_id: str, description: str=''):
        return self.whitelist_mgr.update_description(calling_station_id, description)

    def admin_list_authorized_numbers(self) -> list:
        return self.whitelist_mgr.list_numbers()

    def admin_set_auth_mode(self, mode: str):
        self.whitelist_mgr.set_mode(mode)

    def admin_get_auth_mode(self) -> str:
        return self.whitelist_mgr.mode

    def get_stats(self) -> Dict[str, Any]:
        pools = self.ip_manager.list_pools()
        subnets_list = [p['subnet'] for p in pools]
        total_ips = sum((p['total_ips'] for p in pools))
        accept_rate_pct = round(self._accept_counter / self._request_counter * 100, 1) if self._request_counter > 0 else 0.0
        return {
            'total_requests': self._request_counter,
            'accepted': self._accept_counter,
            'accepted_requests': self._accept_counter,
            'rejected': self._reject_counter,
            'rejected_requests': self._reject_counter,
            'accept_rate': f'{accept_rate_pct:.1f}%',
            'accept_rate_raw': accept_rate_pct,
            'active_leases': len(self.ip_manager.list_leases()),
            'available_ips': self.ip_manager.available_count(),
            'total_ips': total_ips,
            'pool_capacity': total_ips,
            'total_pools': len(pools),
            'auth_mode': 'WHITELIST',
            'authorized_numbers': self.whitelist_mgr.count(),
            'active_authorized_numbers': self.whitelist_mgr.active_count(),
            'subnet': ', '.join(subnets_list),
            'subnets': subnets_list
        }

    def __repr__(self) -> str:
        return f'RadiusServer(mode={self.whitelist_mgr.mode}, authorized={self.whitelist_mgr.count()}, pools={len(self.ip_manager.subnets)}, requests={self._request_counter}, active_leases={len(self.ip_manager.list_leases())})'
RadiusServer = RadiusServer

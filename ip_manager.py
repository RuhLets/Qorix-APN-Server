import ipaddress
import logging
import threading
import time
from typing import Any, Dict, List, Optional, Set, Union
logger = logging.getLogger(__name__)

class IPManager:

    def __init__(self, subnet: Union[str, List[str]]='10.0.0.0/24'):
        self._lock = threading.Lock()
        self._lease_times: Dict[str, float] = {}  # Kira atanma zamanları (Unix timestamp)
        self._subnets: List[ipaddress.IPv4Network] = []
        self._leases: Dict[str, str] = {}
        self._used_ips: Set[str] = set()
        self._reserved_ips: Set[str] = set()
        if isinstance(subnet, str):
            subnets_to_add = [subnet]
        else:
            subnets_to_add = subnet
        for s in subnets_to_add:
            self.add_pool(s)
        logger.info('IPManager baslatildi. Toplam havuz: %d | Toplam bos IP: %d', len(self._subnets), self.available_count())

    @property
    def subnet(self) -> ipaddress.IPv4Network:
        if self._subnets:
            return self._subnets[0]
        return ipaddress.IPv4Network('0.0.0.0/32')

    @property
    def subnets(self) -> List[ipaddress.IPv4Network]:
        return list(self._subnets)

    def add_pool(self, subnet_str: str) -> ipaddress.IPv4Network:
        try:
            net = ipaddress.IPv4Network(subnet_str.strip(), strict=False)
        except Exception as e:
            raise ValueError(f"Gecersiz subnet formati '{subnet_str}': {e}")
        for existing in self._subnets:
            if existing == net:
                raise ValueError(f"'{subnet_str}' havuzu zaten sistemde tanimli.")
            if net.overlaps(existing):
                raise ValueError(f"'{subnet_str}' havuzu mevcut '{existing}' havuzu ile cakismaktadir.")
        self._subnets.append(net)
        self._reserved_ips.add(str(net.network_address))
        self._reserved_ips.add(str(net.broadcast_address))
        logger.info('[HAVUZ EKLENDI] %s | Toplam havuz sayisi: %d | Toplam bos IP: %d', net, len(self._subnets), self.available_count())
        return net

    def set_primary_pool(self, subnet_str: str) -> ipaddress.IPv4Network:
        try:
            target_net = ipaddress.IPv4Network(subnet_str.strip(), strict=False)
        except Exception as e:
            raise ValueError(f"Gecersiz subnet: {e}")
        for idx, s in enumerate(self._subnets):
            if s == target_net:
                if idx != 0:
                    moved = self._subnets.pop(idx)
                    self._subnets.insert(0, moved)
                    logger.info('[BIRINCIL HAVUZ GUNCLLENDI] %s birincil havuz yapildi.', moved)
                return s
        # Subnet not currently in list, add it as primary
        net = self.add_pool(subnet_str)
        if self._subnets[-1] == net:
            self._subnets.insert(0, self._subnets.pop())
        logger.info('[BIRINCIL HAVUZ GUNCLLENDI] Yeni havuz %s eklendi ve birincil yapildi.', net)
        return net

    def remove_pool(self, subnet_str: str, force: bool=False) -> ipaddress.IPv4Network:
        if len(self._subnets) <= 1:
            raise ValueError('Sistemdeki son IP havuzu silinemez. Once yeni bir havuz ekleyin.')
        try:
            target_net = ipaddress.IPv4Network(subnet_str.strip(), strict=False)
        except Exception as e:
            raise ValueError(f'Gecersiz subnet: {e}')
        matched = None
        for s in self._subnets:
            if s == target_net:
                matched = s
                break
        if not matched:
            raise ValueError(f"'{subnet_str}' havuzu tanimli havuzlar arasinda bulunamadi.")
        leases_in_pool = {}
        for cid, ip in self._leases.items():
            if ipaddress.IPv4Address(ip) in matched:
                leases_in_pool[cid] = ip
        if leases_in_pool and (not force):
            raise ValueError(f"'{matched}' havuzunda {len(leases_in_pool)} aktif IP kirasi bulunuyor. Once kiralari iptal edin veya 'force=True' parametresini kullanin.")
        if leases_in_pool and force:
            for cid, ip in leases_in_pool.items():
                self._leases.pop(cid, None)
                self._used_ips.discard(ip)
                logger.warning("[HAVUZ SILME] ID '%s' icin '%s' kirasi zorunlu olarak iptal edildi.", cid, ip)
        self._subnets.remove(matched)
        self._reserved_ips.discard(str(matched.network_address))
        self._reserved_ips.discard(str(matched.broadcast_address))
        logger.info('[HAVUZ SILINDI] %s | Kalan havuz sayisi: %d | Toplam bos IP: %d', matched, len(self._subnets), self.available_count())
        return matched

    def list_pools(self) -> List[Dict[str, Any]]:
        result = []
        for net in self._subnets:
            total_hosts = sum((1 for _ in net.hosts()))
            used_in_this_net = sum((1 for ip_str in self._used_ips if ipaddress.IPv4Address(ip_str) in net))
            avail_in_this_net = max(0, total_hosts - used_in_this_net)
            usage_pct = used_in_this_net / total_hosts * 100 if total_hosts > 0 else 0.0
            result.append({'subnet': str(net), 'network_address': str(net.network_address), 'netmask': str(net.netmask), 'broadcast_address': str(net.broadcast_address), 'total_ips': total_hosts, 'used_ips': used_in_this_net, 'available_ips': avail_in_this_net, 'usage_percent': round(usage_pct, 1)})
        return result

    def is_ip_in_pools(self, ip_str: str) -> bool:
        try:
            ip_obj = ipaddress.IPv4Address(ip_str)
            return any((ip_obj in net for net in self._subnets))
        except ValueError:
            return False

    def _find_next_available_ip(self) -> Optional[str]:
        for net in self._subnets:
            for ip in net.hosts():
                ip_str = str(ip)
                if ip_str not in self._reserved_ips and ip_str not in self._used_ips:
                    return ip_str
        return None

    def get_lease_owner(self, ip_str: str) -> Optional[str]:
        for cid, leased_ip in self._leases.items():
            if leased_ip == ip_str:
                return cid
        return None

    def assign_static_ip(self, calling_station_id: str, ip_str: str) -> str:
        with self._lock:
            try:
                ip_obj = ipaddress.IPv4Address(ip_str.strip())
            except ValueError:
                raise ValueError(f"Gecersiz IP adresi formati: '{ip_str}'")
            clean_ip = str(ip_obj)
            if not self.is_ip_in_pools(clean_ip):
                subnets_desc = ', '.join((str(s) for s in self._subnets))
                raise ValueError(f"IP '{clean_ip}', tanimli havuzlar ({subnets_desc}) disinda.")
            if clean_ip in self._reserved_ips:
                raise ValueError(f"IP '{clean_ip}' ag/broadcast adresi oldugu icin atanamaz.")
            owner = self.get_lease_owner(clean_ip)
            if owner and owner != calling_station_id:
                raise ValueError(f"IP '{clean_ip}' zaten '{owner}' numarali cihaza tahsis edilmis. Ayni IP iki cihaza verilemez.")
            if clean_ip in self._used_ips and self._leases.get(calling_station_id) != clean_ip:
                raise ValueError(f"IP '{clean_ip}' zaten baska bir cihaz tarafindan kullanilmaktadir.")
            old_ip = self._leases.get(calling_station_id)
            if old_ip and old_ip != clean_ip:
                self._used_ips.discard(old_ip)
            self._leases[calling_station_id] = clean_ip
            self._used_ips.add(clean_ip)
            self._lease_times[calling_station_id] = time.time()
            logger.info('Sabit IP tahsis edildi. ID: %s -> IP: %s | Toplam aktif kira: %d', calling_station_id, clean_ip, len(self._leases))
            return clean_ip

    def assign_ip(self, calling_station_id: str) -> str:
        with self._lock:
            if calling_station_id in self._leases:
                return self._leases[calling_station_id]
            new_ip = self._find_next_available_ip()
            if new_ip is None:
                subnets_desc = ', '.join(str(s) for s in self._subnets)
                raise RuntimeError(f'IP havuzları tükendi! Tanımlı havuzlar ({subnets_desc}) içinde boş IP kalmadı.')
            self._leases[calling_station_id] = new_ip
            self._used_ips.add(new_ip)
            self._lease_times[calling_station_id] = time.time()
            logger.info('Yeni sabit IP atandı. ID: %s -> IP: %s | Toplam aktif kira: %d', calling_station_id, new_ip, len(self._leases))
            return new_ip

    def get_ip(self, calling_station_id: str) -> Optional[str]:
        return self._leases.get(calling_station_id)

    def revoke_ip(self, calling_station_id: str) -> Optional[str]:
        with self._lock:
            if calling_station_id not in self._leases:
                return None
            revoked_ip = self._leases.pop(calling_station_id)
            self._used_ips.discard(revoked_ip)
            self._lease_times.pop(calling_station_id, None)
            logger.info('[ADMIN] Kira iptal edildi. ID: %s, Serbest birakilan IP: %s', calling_station_id, revoked_ip)
            return revoked_ip

    def change_ip(self, calling_station_id: str, new_ip: Optional[str]=None) -> str:
        with self._lock:
            old_ip = self._leases.get(calling_station_id)
            if new_ip is not None:
                try:
                    ip_obj = ipaddress.IPv4Address(new_ip.strip())
                except ValueError:
                    raise ValueError(f"Gecersiz IP adresi formati: '{new_ip}'")
                clean_new_ip = str(ip_obj)
                if not any((ip_obj in net for net in self._subnets)):
                    subnets_desc = ', '.join((str(s) for s in self._subnets))
                    raise ValueError(f"IP '{clean_new_ip}', tanimli havuzlar ({subnets_desc}) disinda.")
                if clean_new_ip in self._reserved_ips:
                    raise ValueError(f"IP '{clean_new_ip}' ag/broadcast adresi oldugu icin atanamaz.")
                owner = self.get_lease_owner(clean_new_ip)
                if owner and owner != calling_station_id:
                    raise ValueError(f"IP '{clean_new_ip}' zaten '{owner}' numarali cihaza tahsis edilmis.")
                if clean_new_ip in self._used_ips and clean_new_ip != old_ip:
                    raise ValueError(f"IP '{clean_new_ip}' zaten kullanimda.")
                assigned_ip = clean_new_ip
            else:
                if old_ip:
                    self._used_ips.discard(old_ip)
                assigned_ip = self._find_next_available_ip()
                if assigned_ip is None:
                    if old_ip:
                        self._used_ips.add(old_ip)
                    raise RuntimeError('Otomatik IP degistirme basarisiz: Havuzlarda bos IP kalmadi.')
            if old_ip:
                self._used_ips.discard(old_ip)
            self._leases[calling_station_id] = assigned_ip
            self._used_ips.add(assigned_ip)
            self._lease_times[calling_station_id] = time.time()
            logger.info('[ADMIN] Sabit IP guncellendi. ID: %s | %s -> %s', calling_station_id, old_ip or 'YOK', assigned_ip)
            return assigned_ip

    def available_count(self) -> int:
        total_available = 0
        for net in self._subnets:
            total_hosts = sum((1 for _ in net.hosts()))
            used = sum((1 for ip_str in self._used_ips if ipaddress.IPv4Address(ip_str) in net))
            total_available += max(0, total_hosts - used)
        return total_available

    def total_count(self) -> int:
        return sum((sum((1 for _ in net.hosts())) for net in self._subnets))

    def list_leases(self) -> Dict[str, str]:
        with self._lock:
            return dict(self._leases)

    def get_expired_leases(self, max_age_seconds: int = 86400) -> Dict[str, str]:
        """Tüm IP atamaları kalıcı/sabit olduğundan hiçbir kira zaman aşımına uğramaz."""
        return {}

    def get_lease_age(self, calling_station_id: str) -> Optional[float]:
        """Bir kiranın yaşını saniye olarak döndürür, yoksa None."""
        assigned_time = self._lease_times.get(calling_station_id)
        if assigned_time is None:
            return None
        return time.time() - assigned_time

    def load_lease_time(self, calling_station_id: str, assigned_at: str) -> None:
        """Persistence'dan yüklenen kira zamanını kaydeder."""
        try:
            from datetime import datetime, timezone
            dt = datetime.fromisoformat(assigned_at.replace('Z', '+00:00'))
            self._lease_times[calling_station_id] = dt.timestamp()
        except Exception:
            self._lease_times[calling_station_id] = time.time()

    def is_ip_available(self, ip: str) -> bool:
        return self.is_ip_in_pools(ip) and ip not in self._used_ips and (ip not in self._reserved_ips)

    def __repr__(self) -> str:
        subnets_str = ', '.join((str(s) for s in self._subnets))
        return f'IPManager(pools=[{subnets_str}], active_leases={len(self._leases)}, available={self.available_count()})'

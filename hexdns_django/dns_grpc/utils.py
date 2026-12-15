import typing
import dnslib
import hashlib
import publicsuffixlist
import django_keycloak_auth.clients
import requests
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from dns_grpc import models, tasks
from django.conf import settings

psl = publicsuffixlist.PublicSuffixList()


def get_priv_key_p384_bytes():
    priv_key = ec.generate_private_key(curve=ec.SECP384R1(), backend=default_backend())
    priv_key_bytes = priv_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=NoEncryption()
    ).decode()
    return priv_key_bytes


def get_priv_key_ed448_bytes():
    priv_key = ed448.Ed448PrivateKey.generate()
    priv_key_bytes = priv_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=NoEncryption()
    ).decode()
    return priv_key_bytes


def get_feedback_url(description: str, reference: str):
    if settings.FEEDBACK_URL == "none":
        return None
    access_token = django_keycloak_auth.clients.get_access_token()
    r = requests.post(f"{settings.FEEDBACK_URL}/api/feedback_request/", json={
        "description": description,
        "action_reference": reference
    }, headers={
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/json"
    })
    r.raise_for_status()
    data = r.json()
    return data["public_url"]


def log_usage(user, extra=0, can_reject=True, off_session=True, redirect_uri=None):
    client_token = django_keycloak_auth.clients.get_access_token()
    resources = django_keycloak_auth.clients.get_uma_client().resource_set_list(client_token, owner=user.username)
    user_zone_count = models.DNSZone.objects.filter(resource_id__in=resources, charged=True).count() \
                      + models.SecondaryDNSZone.objects.filter(resource_id__in=resources, charged=True).count() \
                      + models.ReverseDNSZone.objects.filter(resource_id__in=resources, charged=True).count() \
                      + extra
    if not user.account.subscription_id:
        r = requests.post(f"{settings.BILLING_URL}/subscribe_user/{user.username}/", json={
            "plan_id": settings.BILLING_PLAN_ID,
            "initial_usage": user_zone_count,
            "can_reject": can_reject,
            "off_session": off_session,
            "redirect_uri": redirect_uri
        }, headers={
            "Authorization": f"Bearer {client_token}"
        })
        if r.status_code in (200, 302):
            data = r.json()
            user.account.subscription_id = data["id"]
            user.account.subscription_active = True
            user.account.save()
            if r.status_code == 302:
                return "redirect", data["redirect_uri"]
            elif r.status_code == 200:
                return "ok", None
            else:
                return "error", None
        else:
            return "error", 'There was an unexpected error'
    else:
        r = requests.post(
            f"{settings.BILLING_URL}/log_usage/{user.account.subscription_id}/", json={
                "usage": user_zone_count,
                "can_reject": can_reject,
                "off_session": off_session,
                "redirect_uri": redirect_uri
            }, headers={
                "Authorization": f"Bearer {client_token}"
            }
        )
        if r.status_code in (200, 302):
            if r.status_code == 302:
                data = r.json()
                return "redirect", data["redirect_uri"]
            elif r.status_code == 200:
                return "ok", None
            else:
                return "error", None
        else:
            return "error", 'There was an unexpected error'


EC_DNSSEC_ALGORITHMS = {
    "secp256r1": (13, 32),
    "secp384r1": (14, 48),
}


def get_dnskeys():
    out = []
    for k in settings.DNSSEC_PUBKEYS:
        if isinstance(k, ec.EllipticCurvePublicKey):
            if k.curve.name not in EC_DNSSEC_ALGORITHMS:
                raise ValueError(f"Unsupported DNSSEC curve {k.curve.name}")
            algorithm, size = EC_DNSSEC_ALGORITHMS[k.curve.name]
            nums = k.public_numbers()
            out.append(dnslib.DNSKEY(
                flags=257,
                protocol=3,
                algorithm=algorithm,
                key=nums.x.to_bytes(size, byteorder="big") + nums.y.to_bytes(size, byteorder="big"),
            ))
        elif isinstance(k, ed25519.Ed25519PublicKey):
            out.append(dnslib.DNSKEY(
                flags=257,
                protocol=3,
                algorithm=15,
                key=k.public_bytes_raw()
            ))
        elif isinstance(k, ed448.Ed448PublicKey):
            out.append(dnslib.DNSKEY(
                flags=257,
                protocol=3,
                algorithm=16,
                key=k.public_bytes_raw()
            ))
        else:
            raise ValueError("Unsupported DNSSEC key type")
    return out


def make_zone_digests(zone_name: typing.Union[str, dnslib.DNSLabel]):
    if not isinstance(zone_name, dnslib.DNSLabel):
        zone_name = dnslib.DNSLabel(zone_name)
    out = []
    for rd in get_dnskeys():
        buffer = dnslib.DNSBuffer()
        buffer.encode_name(zone_name)
        rd.pack(buffer)
        digest = hashlib.sha256(buffer.data).digest()
        tag = tasks.make_key_tag(rd, flags=257)
        out.append(dnslib.DS(
            key_tag=tag,
            algorithm=rd.algorithm,
            digest_type=2,
            digest=digest,
        ))
    return out


def valid_zone(zone_root_txt):
    zone_root = dnslib.DNSLabel(zone_root_txt)
    other_zones = list(models.DNSZone.objects.all()) + list(models.SecondaryDNSZone.objects.all())
    if not psl.is_private(zone_root_txt):
        return "Zone not a publicly registrable domain"
    else:
        for zone in other_zones:
            other_zone_root = dnslib.DNSLabel(zone.zone_root.lower())
            if zone_root.matchSuffix(other_zone_root):
                return "Same or more generic zone already exists"

    return None


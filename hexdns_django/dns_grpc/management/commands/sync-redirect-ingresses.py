from django.core.management.base import BaseCommand
from dns_grpc import models


class Command(BaseCommand):
    help = 'Creates redirect ingresses for active zones and removes them for inactive zones'

    def handle(self, *args, **options):
        for zone in models.DNSZone.objects.all():
            print(f"Syncing redirect ingresses for {zone} (active={zone.active})")
            zone.sync_redirect_ingresses()

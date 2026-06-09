from rest_framework import serializers
from .models import Device, ScanEvent, Alert


class DeviceSerializer(serializers.ModelSerializer):
    class Meta:
        model  = Device
        fields = '__all__'


class ScanEventSerializer(serializers.ModelSerializer):
    device_label = serializers.CharField(source='device.__str__', read_only=True)

    class Meta:
        model  = ScanEvent
        fields = ['id', 'device', 'device_label', 'event_type', 'ip_address', 'timestamp']


class AlertSerializer(serializers.ModelSerializer):
    device_label = serializers.CharField(source='device.__str__', read_only=True)

    class Meta:
        model  = Alert
        fields = ['id', 'device', 'device_label', 'message', 'is_read', 'created_at']
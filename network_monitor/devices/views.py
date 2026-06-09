from django.shortcuts import render

from rest_framework import viewsets
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .models import Device, ScanEvent, Alert
from .serializers import DeviceSerializer, ScanEventSerializer, AlertSerializer


class DeviceViewSet(viewsets.ModelViewSet):
    queryset = Device.objects.all()
    serializer_class = DeviceSerializer
    permission_classes = [IsAuthenticated]

    @action(detail=True, methods=['post'])
    def mark_known(self, request, pk=None):
        device = self.get_object()
        device.is_known = True
        device.save()
        return Response({'status': 'ok'})

    @action(detail=True, methods=['post'])
    def mark_unknown(self, request, pk=None):
        device = self.get_object()
        device.is_known = False
        device.save()
        return Response({'status': 'ok'})


class ScanEventViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = ScanEvent.objects.all()
    serializer_class = ScanEventSerializer
    permission_classes = [IsAuthenticated]


class AlertViewSet(viewsets.ModelViewSet):
    queryset = Alert.objects.all()
    serializer_class = AlertSerializer
    permission_classes = [IsAuthenticated]

    @action(detail=True, methods=['post'])
    def mark_read(self, request, pk=None):
        alert = self.get_object()
        alert.is_read = True
        alert.save()
        return Response({'status': 'ok'})

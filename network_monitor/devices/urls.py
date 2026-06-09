from rest_framework.routers import DefaultRouter
from . import views

router = DefaultRouter()
router.register('devices', views.DeviceViewSet)
router.register('events',  views.ScanEventViewSet)
router.register('alerts',  views.AlertViewSet)

urlpatterns = router.urls
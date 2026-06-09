from django.contrib import admin
from django.urls import path, include
from network_monitor.auth_views import login_view, logout_view

urlpatterns = [
    path('admin/',   admin.site.urls),
    path('api/',     include('devices.urls')),
    path('',         include('scanner.urls')),
    path('login/',   login_view,  name='login'),
    path('logout/',  logout_view, name='logout'),
]
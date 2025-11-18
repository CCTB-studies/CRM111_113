from django.urls import path
from . import views

app_name = 'cew434app'

urlpatterns = [
    path('', views.upload_file_view, name='upload'),
    path('mitigation/', views.mitigation_guide_view, name='mitigation_guide'),
]

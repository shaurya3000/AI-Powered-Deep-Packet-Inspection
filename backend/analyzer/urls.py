from django.urls import path
from . import live
from . import views
urlpatterns=[path('',views.dashboard,name='dashboard'),path('reports/<int:pk>/',views.report_view,name='report'),path('reports/<int:pk>/download/',views.download,name='download'),path('reports/<int:pk>/delete/',views.delete,name='delete'),path('api/analyze/',views.api_analyze,name='api_analyze')]
urlpatterns.append(path('api/live/',live.control,name='live'))
urlpatterns.append(path('models/',views.model_results,name='models'))

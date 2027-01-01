import json
import logging
from pathlib import Path
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_POST, require_http_methods
from .analysis import analyze, MAX_UPLOAD
from .models import Report
logger = logging.getLogger(__name__)


def process(request, export=False):
    upload = request.FILES.get('capture')
    if not upload or upload.size > MAX_UPLOAD:
        raise ValueError('Choose a classic Ethernet PCAP file no larger than 32 MiB.')
    if not upload.name.lower().endswith('.pcap'):
        raise ValueError('Choose a .pcap file (not .pcapng).')
    return analyze(upload, request.POST.get('ip',''),request.POST.get('domain',''),request.POST.get('protocol',''), export, request.POST)


def context(report=None, error=None, form=None):
    history = Report.objects.defer('data').order_by('-created_at', '-pk')[:10]
    if report is None:
        report = Report.objects.order_by('-created_at', '-pk').first()
    data = report.data if report else json.loads(
        Path(__file__).with_name('example.json').read_text(encoding='utf8')
    )
    return {'report': report, 'data': data, 'history': history,
            'error': error, 'form': form or {}}


@require_http_methods(['GET','POST'])
def dashboard(request):
    if request.method=='GET':
        return render(request,'analyzer/dashboard.html',context())
    try:
        export=request.POST.get('action')=='export'
        data, pcap=process(request,export)
        if export:
            response=HttpResponse(pcap,content_type='application/vnd.tcpdump.pcap')
            response['Content-Disposition']='attachment; filename="filtered.pcap"'
            return response
        report=Report.objects.create(filename=request.FILES['capture'].name[:255],data=data)
        return redirect('report',pk=report.pk)
    except (ValueError,RuntimeError) as exc:
        return render(request,'analyzer/dashboard.html',context(error=str(exc),form=request.POST),status=400)
    except Exception:
        logger.exception('Analysis failed')
        return render(request,'analyzer/dashboard.html',context(error='Analysis failed. Check the server terminal.'),status=500)


@require_GET
def report_view(request,pk):
    return render(request,'analyzer/dashboard.html',context(get_object_or_404(Report,pk=pk)))


@require_POST
def api_analyze(request):
    try:
        data,_=process(request)
        return JsonResponse(data)
    except (ValueError,RuntimeError) as exc:
        return JsonResponse({'error':str(exc)},status=400)
    except Exception:
        logger.exception('API analysis failed')
        return JsonResponse({'error':'Analysis failed.'},status=500)


@require_GET
def download(request,pk):
    report=get_object_or_404(Report,pk=pk)
    response=HttpResponse(json.dumps(report.data,indent=2),content_type='application/json')
    response['Content-Disposition']=f'attachment; filename="report-{pk}.json"'
    return response


@require_POST
def delete(request,pk):
    get_object_or_404(Report,pk=pk).delete()
    return redirect('dashboard')


@require_GET
def model_results(request):
    from .ids import evaluation
    data=evaluation()
    models=[]
    for name,result in data['results'].items():
        scores=result['scores']
        rows=[]
        for label in data['labels']+['macro avg']:
            item=scores[label]
            rows.append((label,item['precision'],item['recall'],item['f1-score'],int(item['support'])))
        models.append(dict(name=name,rows=rows,accuracy=scores['accuracy'],
                           matrix=list(zip(data['labels'],result['matrix']))))
    return render(request,'analyzer/models.html',{'models':models,'data':data})

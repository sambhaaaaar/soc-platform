from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from alerts.models import AgentTask
import json

@csrf_exempt
def telemetry_ingest(request):
    """
    Receives raw logs from the Athena Agent and pushes them into Elasticsearch.
    For MVP, we just acknowledge receipt. A full implementation would push to ES.
    """
    if request.method == 'POST':
        try:
            data = json.loads(request.body)
            # Here we would normally take data['events'] and push to ES
            return JsonResponse({"status": "success", "message": f"Received {len(data.get('events', []))} events."})
        except Exception as e:
            return JsonResponse({"status": "error", "message": str(e)}, status=400)
    return JsonResponse({"status": "error", "message": "POST required"}, status=405)


@csrf_exempt
def poll_tasks(request):
    """
    Agent polls this endpoint to see if there are any pending Active Response commands.
    """
    if request.method == 'GET':
        tasks = AgentTask.objects.filter(status=AgentTask.Status.PENDING)
        tasks_data = []
        for task in tasks:
            tasks_data.append({
                "id": task.id,
                "command": task.command,
                "target": task.target
            })
        return JsonResponse({"tasks": tasks_data})
    return JsonResponse({"status": "error", "message": "GET required"}, status=405)


@csrf_exempt
def complete_task(request, task_id):
    """
    Agent reports back the result of executing a command.
    """
    if request.method == 'POST':
        try:
            data = json.loads(request.body)
            task = AgentTask.objects.get(id=task_id)
            task.status = data.get('status', AgentTask.Status.COMPLETED)
            task.result = data.get('result', '')
            task.save()
            return JsonResponse({"status": "success"})
        except AgentTask.DoesNotExist:
            return JsonResponse({"status": "error", "message": "Task not found"}, status=404)
        except Exception as e:
            return JsonResponse({"status": "error", "message": str(e)}, status=400)
    return JsonResponse({"status": "error", "message": "POST required"}, status=405)

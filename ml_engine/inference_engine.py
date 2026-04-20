# ml_engine/inference_engine.py
from ml_engine.plugin_loader import PluginLoader

class InferenceEngine:
    def __init__(self):
        loader = PluginLoader()
        self.detectors = loader.load_plugins()
        print(f"✅ Loaded {len(self.detectors)} detectors:")

    def scan(self, request):
        alerts = []
        
        for detector in self.detectors:
            try:
                result = detector.detect(request)
                if result:
                    result['detector'] = detector.__class__.__name__
                    alerts.append(result)
            except Exception as e:
                print(f"Error in {detector.__class__.__name__}: {e}")
        
        # Sort by confidence
        alerts.sort(key=lambda x: x['confidence'], reverse=True)
        
        return alerts  # Return ALL alerts, not just the highest

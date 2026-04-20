import os
import importlib


class PluginLoader:

    def __init__(self):

        self.plugins = []

    def load_plugins(self):

        for plugin in os.listdir("plugins"):

            try:

                module = f"plugins.{plugin}.detector"

                mod = importlib.import_module(module)

                for item in dir(mod):

                    obj = getattr(mod, item)

                    if isinstance(obj, type):

                        self.plugins.append(obj())

            except:
                pass

        return self.plugins

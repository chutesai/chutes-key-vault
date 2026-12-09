from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("chutes-guest-common")
except PackageNotFoundError:
    # Measured images run this source tree from PYTHONPATH, without installed package metadata.
    __version__ = "0+source"

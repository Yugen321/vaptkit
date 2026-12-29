from setuptools import find_packages, setup

setup(
    name="vaptkit",
    version="0.1.0",
    packages=find_packages(include=["vaptkit", "vaptkit.*"]),
    include_package_data=True,
    install_requires=[
        "requests>=2.31",
        "click>=8.1",
        "PyYAML>=6.0",
        "Jinja2>=3.1",
        "beautifulsoup4>=4.12",
        "PyJWT>=2.8",
    ],
    entry_points={
        "console_scripts": [
            "vaptkit=vaptkit.cli:cli",
        ],
    },
    python_requires=">=3.9",
)

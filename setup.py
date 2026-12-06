from setuptools import setup, find_packages

setup(
    name="argus-identity-defense",
    version="1.0.0",
    description="Enterprise Active Directory & Identity Threat Graph Engine: Kerberoasting, AS-REP Roasting, Attack Path Discovery, Shadow Admin ACL Auditing, and Zero Trust GPO Hardening",
    author="Mr. Girish Ramesh Kukreja",
    author_email="kukrejaagirish@gmail.com",
    packages=find_packages(),
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "argus=argus.cli:main",
        ],
    },
    classifiers=[
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Operating System :: OS Independent",
    ],
)

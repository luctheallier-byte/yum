"""
Setup script for Vulnerability Checker
"""

from setuptools import setup, find_packages
from pathlib import Path

# Read the README file
readme_file = Path(__file__).parent / 'README.md'
long_description = readme_file.read_text() if readme_file.exists() else ''

setup(
    name='vulnerability-checker',
    version='1.0.0',
    description='A tool to verify CVE patch status on RHEL/CentOS systems',
    long_description=long_description,
    long_description_content_type='text/markdown',
    author='Vulnerability Checker Team',
    author_email='',
    url='',
    packages=find_packages(),
    python_requires='>=3.8',
    install_requires=[
        # No external dependencies - uses only standard library
    ],
    entry_points={
        'console_scripts': [
            'vuln-check=src.main:main',
        ],
    },
    classifiers=[
        'Development Status :: 4 - Beta',
        'Intended Audience :: System Administrators',
        'Topic :: System :: Systems Administration',
        'Topic :: Security',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3.8',
        'Programming Language :: Python :: 3.9',
        'Programming Language :: Python :: 3.10',
        'Programming Language :: Python :: 3.11',
        'Operating System :: POSIX :: Linux',
    ],
    keywords='cve vulnerability security rhel centos yum dnf',
)

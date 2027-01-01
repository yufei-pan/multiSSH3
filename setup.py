import setuptools
from setuptools import setup
from multiSSH3 import version

classifiers = [
    'Programming Language :: Python :: 3',
    'Operating System :: POSIX :: Linux',
    'Operating System :: MacOS',
    'Operating System :: Microsoft :: Windows',
]
# setuptools 77+ (PEP 639) takes an SPDX license expression and warns about license classifiers (an error next to an
# expression); older ones (the newest for Python 3.8 and earlier, so all a Python 3.6 install has) know only the
# free-text license and the classifier. The LICENSE text reaches their sdist through MANIFEST.in.
if int(setuptools.__version__.split('.')[0]) >= 77:
    license_metadata = {'license_expression': 'GPL-3.0-or-later', 'license_files': ['LICENSE']}
else:
    license_metadata = {'license': 'GPL-3.0-or-later'}
    classifiers.append('License :: OSI Approved :: GNU General Public License v3 or later (GPLv3+)')

setup(
    name='multiSSH3',
    version=version,
    description='Run commands on multiple hosts via SSH',
    long_description=open('README.md', encoding='utf-8').read().replace('](docs/', '](https://github.com/yufei-pan/multiSSH3/blob/main/docs/'),  # (PyPI's page cannot follow a relative link)
    long_description_content_type='text/markdown',
    author='Yufei Pan',
    author_email='pan@zopyr.us',
    url='https://github.com/yufei-pan/multiSSH3',
    py_modules=['multiSSH3', 'mssh_complete'],
    # The mixed-case command is a script file and not an entry point: pip 9 (stock on EL7 and EL8) reads entry_points.txt with a
    # parser that folds case, so two commands that differ only in case make it fail to upgrade or uninstall the package.
    # The wheel for macOS, made from the plain one when a release is built, leaves it out: there it is the same file as multissh3.
    scripts=['scripts/multiSSH3'],
    entry_points={
        'console_scripts': [
            'mssh=multiSSH3:main',
            'mssh3=multiSSH3:main',
            'multissh=multiSSH3:main',
            'multissh3=multiSSH3:main',
            'mssh-complete=mssh_complete:main',
        ],
    },
    classifiers=classifiers,
    python_requires='>=3.6',
    **license_metadata
)

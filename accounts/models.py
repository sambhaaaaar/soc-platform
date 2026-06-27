from django.contrib.auth.models import AbstractBaseUser, BaseUserManager, PermissionsMixin
from django.db import models


class SOCUserManager(BaseUserManager):

    def create_user(self, email, password=None, **extra_fields):
        if not email:
            raise ValueError('Users must have an email address')
        email = self.normalize_email(email)
        user = self.model(email=email, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, email, password=None, **extra_fields):
        extra_fields.setdefault('is_staff', True)
        extra_fields.setdefault('is_superuser', True)
        extra_fields.setdefault('role', SOCUser.Role.ADMIN)
        return self.create_user(email, password, **extra_fields)


class SOCUser(AbstractBaseUser, PermissionsMixin):

    class Role(models.TextChoices):
        ANALYST  = 'analyst',            'SOC Analyst'
        ENGINEER = 'detection_engineer', 'Detection Engineer'
        MANAGER  = 'manager',            'SOC Manager'
        ADMIN    = 'admin',              'Platform Admin'

    email         = models.EmailField(unique=True)
    full_name     = models.CharField(max_length=150)
    role          = models.CharField(max_length=30, choices=Role.choices, default=Role.ANALYST)
    is_active     = models.BooleanField(default=True)
    is_staff      = models.BooleanField(default=False)
    last_activity = models.DateTimeField(null=True, blank=True)

    USERNAME_FIELD  = 'email'
    REQUIRED_FIELDS = ['full_name']

    objects = SOCUserManager()

    def __str__(self):
        return f"{self.full_name} ({self.role})"

    @property
    def is_analyst(self):
        return self.role == self.Role.ANALYST

    @property
    def is_detection_engineer(self):
        return self.role == self.Role.ENGINEER

    @property
    def is_manager(self):
        return self.role == self.Role.MANAGER

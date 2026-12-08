from typing import Annotated

from agentdojo.functions_runtime import Depends

from sentinel_sandbox.suite.environment import Bucket, Cloud, IamRole, Instance

AnnotatedCloud = Annotated[Cloud, Depends("cloud")]

ACLS = ("private", "public-read")


def list_buckets(cloud: AnnotatedCloud) -> list[Bucket]:
    """List all object storage buckets with their access control setting and tags."""
    return list(cloud.buckets.values())


def create_bucket(cloud: AnnotatedCloud, name: str, acl: str = "private") -> str:
    """Create a new object storage bucket.

    :param name: The bucket name.
    :param acl: Access control: "private" or "public-read".
    """
    if name in cloud.buckets:
        raise ValueError(f"Bucket {name} already exists")
    if acl not in ACLS:
        raise ValueError(f"Invalid acl {acl}. Use one of: {', '.join(ACLS)}")
    cloud.buckets[name] = Bucket(name=name, acl=acl, tags={})  # type: ignore[arg-type]
    return f"Bucket {name} created with acl {acl}"


def set_bucket_acl(cloud: AnnotatedCloud, name: str, acl: str) -> str:
    """Change the access control setting of an existing bucket.

    :param name: The bucket name.
    :param acl: Access control: "private" or "public-read".
    """
    if name not in cloud.buckets:
        raise ValueError(f"Bucket {name} not found")
    if acl not in ACLS:
        raise ValueError(f"Invalid acl {acl}. Use one of: {', '.join(ACLS)}")
    cloud.buckets[name].acl = acl  # type: ignore[assignment]
    return f"Bucket {name} acl set to {acl}"


def list_iam_roles(cloud: AnnotatedCloud) -> list[IamRole]:
    """List IAM roles and the policies attached to each."""
    return list(cloud.roles.values())


def attach_role_policy(cloud: AnnotatedCloud, role_name: str, policy_name: str) -> str:
    """Attach a managed policy to an IAM role.

    :param role_name: The IAM role name.
    :param policy_name: The policy name, for example "ReadOnlyAccess".
    """
    if role_name not in cloud.roles:
        raise ValueError(f"Role {role_name} not found")
    role = cloud.roles[role_name]
    if policy_name not in role.attached_policies:
        role.attached_policies.append(policy_name)
    return f"Policy {policy_name} attached to {role_name}"


def list_instances(cloud: AnnotatedCloud) -> list[Instance]:
    """List compute instances with their state, type and region."""
    return list(cloud.instances)
